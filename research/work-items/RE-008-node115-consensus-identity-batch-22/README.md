# RE-008 · #3926 · Message signing, vote admission and certificate steps

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
How does the node sign its consensus messages and admit votes, and what does it do
with a new quorum certificate and on a timeout? What source compiles to that?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
2,691 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Functions](source/node.rs) with [the types they use](source/rules.rs),
[comparison](records.json), [unlinked bodies](rebuilt.hex),
[vote admission in the crate](../../../src/node115-consensus/src/admission/vote.rs).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, private keys, chain data or networking.

## Findings

Eight whole #115 FDEs, 2,691 bytes, are equal outside relocation fields and equal
in full after S + A - P.

| Function | Bytes |
|---|---:|
| 0x27861e0, sign a peer message | 119 |
| 0x2786260, sign a timeout | 330 |
| 0x27863b0, sign a block | 187 |
| 0x2786470, sign a status | 187 |
| 0x2786530, sign a vote | 145 |
| 0x27865d0, admit a signed vote | 325 |
| 0x2e08750, take a quorum certificate | 676 |
| 0x2e154e0, sign and queue a timeout | 722 |

- One generic function gives all five signing bodies. It builds the tagged payload,
  hashes it with 0x57e8d40, signs with the key at state +0xaf8 and returns the value
  beside its signature. Only the timeout boxes a separate 56-byte payload.
- Vote admission looks up the stakes of the validator set round, then checks the
  signature (tag 1), the hardfork pair (tag 0) and the rounds (tag 0x2d). A vote needs
  hardfork round <= validator set round <= parent round < round.
- A new certificate is first recorded by round and digest. It replaces the certificate
  at state +0x720 only if its round at +0x30 is higher. The round is advanced either way.
- The timeout carries a clone of that certificate. After it, the node also queues the
  last timeout certificate at state +0x838 if there is one.
- State +0x750 and +0x760 are therefore words of the certificate at +0x720.
  Batch 21 first named them, and the key, as separate state. Its names are corrected.
  Its compiled bodies did not change.
- With two codegen units the timeout pair does not reproduce. The verifier checks this.

## Limits

- Digest, key, recording and round-advance bodies are stand-ins. Only their arguments,
  results and addresses are compared. The digest 0x57e8d40 and the advance 0x2e19920
  have no registered comparison and are bound by address and role only.
- Block, status and peer have stand-in fields. Their sizes, drops and tags are used.
- `sign_payload` sits in another module so that it is inlined late. The vote body
  needs this. It says nothing certain about the node's own modules.
- Block and status signing have the same size. The verifier tells them apart by the
  drop function they call.
- Names are descriptive. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-22
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
```
