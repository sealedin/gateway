package egress

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// maxReplyLine is the longest event of a stream that is renamed; a longer one passes as it came.
const maxReplyLine = 4 << 20

// renamed rewrites the model field of a reply to name, so a class answers with the member that served it. A chunk
// that is not a JSON object passes unchanged. A reply that is not a stream is read whole: its provider has bounded it.
func renamed(body io.ReadCloser, stream bool, name string) (io.ReadCloser, error) {
	quoted, err := json.Marshal(name)
	if err != nil {
		return nil, fmt.Errorf("egress: member name: %w", err)
	}
	if !stream {
		raw, readErr := io.ReadAll(body)
		_ = body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("egress: read reply: %w", readErr)
		}
		return io.NopCloser(bytes.NewReader(renameObject(raw, quoted))), nil
	}
	pr, pw := io.Pipe()
	go func() { _ = pw.CloseWithError(renameStream(pw, body, quoted)) }()
	return &renamedBody{PipeReader: pr, body: body}, nil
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
		line, err := readLine(reader)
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
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

var errLongLine = errors.New("egress: a stream line exceeds the limit")

// readLine is ReadBytes('\n') that refuses a line over twice maxReplyLine, so an upstream cannot fill the memory.
func readLine(reader *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := reader.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > 2*maxReplyLine {
			return nil, errLongLine
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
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
