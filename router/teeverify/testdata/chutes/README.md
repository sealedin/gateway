---
purpose: Provenance and refresh procedure of the recorded Chutes TEE evidence used as offline test vectors
---

# Chutes evidence fixture

Recorded on 2026-10-27 from two public Chutes TEE chutes (see `meta.json` for ids, nonces and hashes): one Blackwell single-GPU instance (`blackwell.json`) and one Hopper 8-GPU protected-PCIe instance (`hopper.json`). Each file holds our random nonce and the `evidence[]` entry exactly as `GET https://api.chutes.ai/chutes/<chute_id>/evidence?nonce=<nonce>` returned it: TDX quote, per-GPU SPDM evidence, the instance TLS certificate, and the signed `attested_body`.

`collateral/` is the Intel PCS v4 collateral go-tdx-guest fetched while verifying these quotes (FMSPC `90c06f000000`), each with the `.headers.json` carrying the issuer-chain headers PCS delivers. `nras/` holds the NRAS v3 verdicts for the same evidence and `jwks.json` the two NVIDIA keys that signed them. Tests pin verification time inside the recorded validity windows, so the vectors stay valid offline; the TCB status was UpToDate at capture.

`quote-field.json` was recorded on 2026-11-05 from a Qwen3.8-27B Blackwell instance: the same format as `blackwell.json` plus `model` and the `e2e_pubkey` the instance served, so it is a recorded positive vector for the key binding. Its signed `attested_body` names the quote `evidence.quote`, where the older instances above say `evidence.tdx_quote`, with the value identical byte for byte. It has no collateral or NRAS verdict here, so its test stubs DCAP and the GPU step.

What `blackwell.json` and `hopper.json` do not contain: the instances' ML-KEM E2EE public keys, which `GET /e2e/instances/<chute_id>` serves only with an API key. The report_data binding to that key is therefore unit-tested on crafted inputs; refresh with a key to add a recorded positive vector.

Refresh: pick a `chute_id` from `https://llm.chutes.ai/v1/models` (`confidential_compute: true`), fetch evidence with `openssl rand -hex 32` as the nonce, post the GPU evidence as an EAT (`{"arch","nonce":<report_data[0:32] hex>,"evidence_list"}`) to `https://nras.attestation.nvidia.com/v3/attest/gpu`, save the JWKS, record the collateral with a go-tdx-guest getter that dumps bodies and headers, and update `meta.json`.

New RTMR0 values come from `make sync-measurements`: it reads Chutes' published list (`router/measurements`), adds only values on a guest image the policy already pins, and refuses a new MRTD or image, which take a person's review. `./build/sync-measurements --check` only reports. Exit codes: 0 current, 1 error or new MRTD, 2 changes pending under `--check`, 3 new image; `make` hides them, so scripts run the binary. A policy change changes the egress image: add a `STALE DIGEST` comment above its pin in `docker-compose.phala.yml` until it is rebuilt and pinned. These values are the provider's own claim, and the policy accepts RTMR0 independently of the image, so check each against evidence from a live instance or the sek8s inputs before merging.

`workload.json` was recorded on 2026-12-26 from a gemma-4-31B heretic instance on guest image 1.6.1: an evidence entry with `workload`, `gpu_evidence_raw` and `nvswitch_evidence_raw`, whose quote binds them in the report data layout of 1.6.0 and later. The `e2e_pubkey` the instance served was not recorded, so the value the layout hashes it into is read from the GPU evidence's requester nonce, which carries the same value. It has no collateral or NRAS verdict here, so its test stubs DCAP and the GPU step.
