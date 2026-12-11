package egress

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
)

const maxReplyLine = 4 << 20

// renamed rewrites the model field of a reply to name, so a class answers with the member that served it. A chunk
// that is not a JSON object passes unchanged.
func renamed(body io.ReadCloser, stream bool, name string) io.ReadCloser {
	quoted, err := json.Marshal(name)
	if err != nil { // a string always encodes
		panic(err)
	}
	pr, pw := io.Pipe()
	go func() {
		if stream {
			_ = pw.CloseWithError(renameStream(pw, body, quoted))
			return
		}
		raw, readErr := io.ReadAll(io.LimitReader(body, maxReplyLine))
		if readErr == nil {
			_, readErr = pw.Write(renameObject(raw, quoted))
		}
		_ = pw.CloseWithError(readErr)
	}()
	return &renamedBody{PipeReader: pr, body: body}
}

type renamedBody struct {
	*io.PipeReader

	body io.Closer
}

func (b *renamedBody) Close() error {
	_ = b.PipeReader.Close()
	return b.body.Close()
}

func renameStream(w io.Writer, body io.Reader, name []byte) error {
	reader := bufio.NewReaderSize(body, bufio.MaxScanTokenSize)
	for {
		line, err := reader.ReadBytes('\n')
		if payload, ok := bytes.CutPrefix(line, []byte("data: ")); ok && len(line) <= maxReplyLine {
			trimmed := bytes.TrimRight(payload, "\r\n")
			line = append(append([]byte("data: "), renameObject(trimmed, name)...), payload[len(trimmed):]...)
		}
		if len(line) > 0 {
			if _, writeErr := w.Write(line); writeErr != nil {
				return writeErr
			}
		}
		if err != nil {
			if err == io.EOF { //nolint:errorlint // ReadBytes returns the sentinel itself
				return nil
			}
			return err
		}
	}
}

// renameObject sets "model" in a JSON object that has one; anything else comes back as it was.
func renameObject(raw, name []byte) []byte {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return raw
	}
	if _, ok := fields["model"]; !ok {
		return raw
	}
	fields["model"] = name
	out, err := json.Marshal(fields)
	if err != nil {
		return raw
	}
	return out
}
