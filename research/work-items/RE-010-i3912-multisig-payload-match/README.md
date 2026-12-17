# RE-010 · #3912 · Multisig payload signer dispatch

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c13e9a10d`. This covers the method in the action-wire closure dossier
and the shared fallback it calls.

| FDE | Raw equal | Equal outside RELA | Placed |
| --- | ---: | ---: | ---: |
| 0x36c3180..0x36c5348 | 8,561/8,648 | 8,560/8,560 | 8,648 |
| 0x3703e90..0x3703ef9 | 102/105 | 101/101 | 105 |

## Evidence

Change types: non-ui

Proof of change: [payload_recovery.rs](../../../src/action-wire/src/payload_recovery.rs)
encodes the payload routes and optional signer behavior. The 92-entry
table at 0x79b120 selects 20 typed checks taking the field at action+8.
The other 72 arms start with no signer. The typed result has a u16 tag.
A value below 418 propagates the error with its remaining 110 bytes.
On success the fallback inspects the option byte. One returns tag 418
and copies the 20 address bytes, including an all-zero address. Absence
calls 0x421bb70 with the two addresses in order, the original action
pointer, chain selector, suffix and signature.

[generate.py](generate.py) combines the Rust action schema and existing
[carrier and constructors](../RE-010-node115-dispatch-switches/README.md)
with the [payload column](../RE-005-node115-action-signing/routes.tsv).
Separate typed receiver functions keep each arm's optional result local.
A single shared None expression collapsed the dispatcher to 4,865 bytes.
Local linkage on the 20 checks produced 8,628 bytes and direct call
relocations. Public receivers retain the observed GOT calls.

Test results: [verify.py](verify.py) checks the digest and exact .eh_frame
extents against whole rustc STT_FUNC sections, plus every table entry
against the [arm study](../action-wire-variant-methods-115/arms.tsv).
Only 23 four-byte object RELA fields are masked, each with addend −4.
The dispatcher has one PC32 table reference, 20 GOTPCREL calls checked
through .rela.dyn and one PLT32 call to the fallback. The fallback's
single PLT32 calls the agent path. Every target destination and every
jump table slot must agree after placement. [Records](records.json)
preserve hashes, raw differences, bindings and offsets for the
[rebuilt function bodies](rebuilt.hex). Table bytes receive no code credit.

Runtime logs: [Offline verification](validation.txt) compares two builds
in distinct directories. Each linked rlib contains the tested object.
[Static replay](replay.py) follows both target functions and intercepts
only the typed and agent children. The [Rust replay](cases.rs) checks
the same arguments, calls and results for 92 actions and all 134 vote
discriminants. Seven scenarios cover present zero and nonzero addresses,
absent signers, and errors 0 and 417 at both child boundaries.

The signature reference in the harness carries test observations and
child replies. The two endpoint error variants model opaque result storage.
The original Rust types, child computations, validity of any signature,
and other action-wire FDEs remain outside this match. Only independently
compiled Rust ran. Component identity remains open.

Reproduce with Python 3.12, pyelftools 0.33, GNU ar and Linux x86-64
rustc 1.95.0 (LLVM 22.1.2, edition 2021, opt-level 3, overflow checks on).

```sh
d=research/work-items/RE-010-i3912-multisig-payload-match
python3 -B "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml
python3 -B -m unittest tests.test_action_wire_variant_methods_115 tests.test_action_wire_signing_digest_115
```
