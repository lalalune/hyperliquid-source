# RE-008 · #3926 · QC validation at 0x595fd20

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a3e331041`. Does clean Rust for `QC::validate` compile to the node's
749-byte function, including its unwind paths?

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) has the two-build comparison with
841 corruption controls and the crate tests. Repository checks run separately.

Proof of change: [Source](source/consensus_types.rs),
[comparison](records.json), [unlinked bodies](rebuilt.hex).

Runtime logs: [Rust tests and static ELF comparison](validation.txt).
No captured execution, chain data or networking.

## Findings

| Whole #115 FDE | Bytes | Raw equal | Outside relocations | After S + A - P |
|---|---:|---:|---:|---:|
| 0x595fd20 `Qc::validate` | 749 | 697 | 689/689 | 749/749 |
| 0x59539d0 `ConsensusError` drop glue | 92 | 86 | 84/84 | 92/92 |

- A hardfork mismatch builds the error first. Signatures are then checked only
  if the certificate's fork version is newer, and success there panics with
  "observed qc for newer hardfork, crashing".
- A round equal to the fork round must equal the initial certificate: all
  rounds at the fork round, a zero hash and no signatures.
- Later rounds need fork <= committed <= certified parent < round. All three
  comparisons are evaluated before the branch.
- The error drop glue frees two strings for tag 0x10 and one string for tags
  0x13 and 0x20. It is the landing pad callee at 0x5960000.

The safe model of the same decisions is
[nested_certificate](../../../src/node115-nested-certificate-decision).

## Limits

- `L1Map` equality (0x4e08870) is compiled here but does not match the target.
  Signature verification (0x595f880) and certificate formatting (0x59406d0)
  are boundaries. These edges are bound by role and address only.
- The 0x50 context bytes before the hardfork, and every error case not used
  here, are layout placeholders and not recovered definitions.
- The panic Location in the target is node/src/consensus/types.rs:119:17. Our
  file has other line numbers. That record is data outside both windows.
- The allocator is a small shim over the sized jemalloc calls. Unwind tables
  were not compared.

## Reproduce from repository root

```bash
P=research/work-items/RE-008-node115-consensus-identity-batch-12
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 "$P/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-nested-certificate-decision/Cargo.toml
```
