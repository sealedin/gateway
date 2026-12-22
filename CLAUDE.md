---
purpose: Agent instructions for the gateway repo: the boundary between the router core and the payment code
---

# gateway: agent instructions

Attested LLM gateway; scope and operator walkthrough in README.md. Keep this file laconic.

## Layout: router core and payment code

- Router core, `router/...`: `enclave`, `egress`, `teeverify`, `measurements`, `gateway`, `keys`, `usage`, `limits`, `drain`, `operator`, `httpjson`, `callstats`, and the test helpers `testsupport` and `testvectors`. These packages are public so that an external module imports them instead of copying them.
- Payment code, `internal/...`: `coinpay`, `bonus`, `x402`, `sales`, `rpcproxy`, `solanarpc`. It is this repository's own and no other module can import it.
- Commands, `cmd/...`, wire the two.

Rules:

- A package under `router/` never imports `internal/` or `cmd/`, in its tests either; `scripts/check-isolation.sh` fails on it. Payment code may import the core.
- An exported name under `router/` is an interface other modules build against: change one deliberately and say so in the commit subject.
- Moving a package between `router/` and `internal/` changes import paths only, never behavior.

## Conventions

- Go, deps pinned by `go.sum`; `make lint` and CI run the linters, `scripts/check-isolation.sh` and `scripts/check-image-pins.sh`; `make test` runs the tests.
- Changes go through a branch and a pull request; `main` is never pushed directly.
- Every `.md` file has YAML frontmatter with `purpose:`; paragraphs are single unwrapped lines. No em-dash in any file.
