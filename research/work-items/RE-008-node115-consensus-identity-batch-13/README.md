# RE-008 · #3926 · QC signature checks at 0x595f880

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `098a74b5e`. Does clean Rust for the signature half of certificate
validation compile to the node's 1,175-byte function, and does `L1Map`
equality, left open by [batch 12](../RE-008-node115-consensus-identity-batch-12/README.md),
follow from the same types?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
1,600 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Source](source/consensus_types.rs),
[comparison](records.json), [unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

| Whole #115 FDE | Bytes | Raw equal | Outside relocations | After S + A - P |
|---|---:|---:|---:|---:|
| 0x595f880 `Qc::verify_signatures` | 1,175 | 1,140 | 1,135/1,135 | 1,175/1,175 |
| 0x4e08870 `L1Map` equality | 425 | 422 | 421/421 | 425/425 |

- Order of checks: stakes for the committed round, then signer collection,
  then quorum, then each signature. The first bad signature returns tag 2 and
  a missing quorum returns tag 7.
- Each signature covers a new vote that holds its own validator address. The
  same address is also passed to the signature check.
- The signing payload has an owned boxed case. Without it the compiler emits
  one landing pad fewer and the function is too short.
- The map iterator is a struct around a two-case enum, and building it has no
  inline hint. A bare enum leaves 17 bytes different in register choice. The
  same shape gives the exact equality function without further changes.

The safe model of the same flow is
[nested_certificate](../../../src/node115-nested-certificate-decision).

## Limits

- The stake lookup, signer collection, quorum test and signature check are
  boundaries. The tree step (0x513b200) and the entry comparison (0x4e550e0)
  are compiled here but do not match. These edges are bound by role and address.
- The vote field order in memory is one of several orders that give the same
  bytes. The unused payload and error cases are layout placeholders.
- The exported `use_*` functions stand in for other users of the types. They
  decide which helpers stay out of line. They are not recovered code.
- ThinLTO with one codegen unit is the profile that matches here. Batch 12
  matches without LTO. Unwind tables were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-13
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-nested-certificate-decision/Cargo.toml
```
