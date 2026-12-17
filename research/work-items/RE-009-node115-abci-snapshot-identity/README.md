# RE-009 · ABCI snapshot publication

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only. This resolves three entries historically named `state_freeze_height_guard_*` in the 41-function diagnostic set. The guard lives in block execution. These three callers publish a snapshot.

| Complete .text FDE | Direct writer | Bytes | Raw equal | Equal outside RELA |
|---|---|---:|---:|---:|
| `0x22ed1f0..0x22ed70a` | `0x26a23d0` | 1,306 | 1,148 | 1,138 / 1,138 |
| `0x5485a60..0x5485f7f` | `0x4e49960` | 1,311 | 1,153 | 1,143 / 1,143 |
| `0x5485f80..0x548649f` | `0x4e45a30` | 1,311 | 1,154 | 1,143 / 1,143 |

## Observations

The live caller reads the inner +0x28 at `0x22ed21a`. It passes that height to `0x38d8240`, then calls `0x2c7d5f0` with the single component `abci_state`. At `0x22ed2bb` the writer gets three references and flag 1. The middle reference points at a zero tag. Two owned results survive the following calls. The slow writers call `0x4e35e90` and `0x4e363c0`, respectively.

At `0x22ed310`, the second periodic path goes to `0x1505a50` with caller `state.rs:201:9`. The failure branch reaches `unwrap_failed` with `state.rs:201:32`. Success passes the first path and the current path to `0x38d7f20`. An error there is destroyed before the unconditional linked-state report to stdout. The description, file names and height use limited debug adapters. The first two string adapters behind the live wrappers end at `0x1689750`, distinct from the configuration display at `0x167fa70`. The two file arguments share one adapter. The message, timestamp and entire seven-argument format string are checked byte for byte.

[The production transition](../../../src/node115-abci/src/state/publication.rs) keeps the two results separate while calls can unwind. [Tests](../../../src/node115-abci/tests/snapshot_publication.rs) check height zero and maximum, argument order, return ownership, preparation failure, ignored link failure and panic during reporting. [The probe](snapshot.rs) instantiates the same generic source. The nested pair of buffers and a machine word, the option type, file operations, logging helpers, lazy value, writer and concrete state layout are reconstruction boundaries. Their native identities or complete semantics are outside these three windows. No fixture writes to a database or runs a captured binary.

## Reproduction and controls

Run from the repository root with the offline dependencies for the [locked probe](../RE-009-node115-abci-maintenance-identity/probe/Cargo.lock).

```sh
p=research/work-items/RE-009-node115-abci-snapshot-identity
python3 -B "$p/audit.py" --out work/abci-publication
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0, ThinLTO with an import limit of 110, one codegen unit for live and eight for replay. The crate boundary uses a separate rlib. These settings reproduce the bodies locally. The original build settings remain unknown. The two replay comparisons share a single complete compiler function. [bodies.bin](bodies.bin) stores unmodified ET_REL function bodies in address order. [compiled.json](compiled.json) retains per-byte differences, field offsets, addends, operand destinations, target hashes and source symbols. Exactly 42 four-byte PC32, PLT32 or GOTPCREL fields per function qualify for normalization. The CONFIG references include offsets 0, 8 and 24. Each field must coincide with a decoded external operand. A changed opcode fails, an operand change is detected independently of the mask and substituting the other replay writer fails the destination check.

The 24 of 41 result measures only the historical subset. Seventeen functions and 72,736 bytes remain in that subset at registration. The full ABCI acceptance gate remains open. [Offline checks](offline.log) include local build and test results and repository-wide limitations. No dependency, callee, vtable or whole-ELF equivalence is credited here.
