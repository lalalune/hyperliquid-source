# RE-009 · Issue #3923 · Recursive reduction cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe base `7d29c42a934fae32658dcca32f0dec06d47a5d80` plus this change.
The question is which of the two row destructors each cleanup path calls.

## Observations

The [direct pair writer](../RE-017-abci-root-tree-115/) at 0x41c7780
reads a tag at row +8 and uses leaf bytes at +9 or the aligned vector
at +16. The [integrated enum](../../../src/node115-abci/src/abci_hash.rs)
now pins the canonical one-byte representation. The Rust test checks both
payload addresses and a two-row MessagePack preimage spanning indices 127
and 128. No malformed discriminants are constructed.

| Caller | Kind | Predicted row callee for both calls | Raw before | Raw after |
| --- | --- | --- | ---: | ---: |
| 0x2312020 | row | 0x2312020 | 185 | 209 |
| 0x2c9f3b0 | node | 0x2312020 | 188 | 209 |
| 0x563a8e0 | node | 0x5b26420 | 191 | 209 |
| 0x5b26420 | row | 0x5b26420 | 189 | 209 |

The [probe](probe/src/main.rs) takes the addresses of the actual drop
functions. It calls neither. Both complete STT_FUNC bodies reproduce the
[earlier objects](../RE-009-node115-abci-hash-batch-identity/) including
the row references at offsets 62 and 158. Node cleanup checks tag +0
and row cleanup checks +8. The iteration stride in both is 48 bytes.
The first call is on the normal path and the second cleans up remaining
children during unwinding.

[Replay](rebuild.py) uses the nearest of the two registered row starts
for each row symbol, including self calls. This is a placement hypothesis
for these copies only. The other four destinations per body come from
the [earlier runtime predictions](../RE-009-i3923-abci-relocations/).
The linker writes S + A − P with A = −4 over zero compiler placeholders.
The entire [stream](linked.bin) is complete before opening the ELF.
These functions were previously inspected, so this is a source-driven
reconstruction with known targets. There are no remaining masks.

## Evidence

- Change types: non-ui
- Proof of change: [Four complete FDEs](records.json) gain 83 raw-equal bytes, taking the selected first-party ABCI set from 64 to 68 raw-equal windows out of 143. The previous candidates remain replayable.
- Test results: [Offline log](offline.log) includes a fresh locked release build, 155 passing Rust tests and one ignored host LZ4 test. [Corruption tests](../../../tests/test_abci_reduction_placement_115.py) switch each recursive edge to the other row copy, perturb the other destinations, flip opcodes and reject missing fields or dirty placeholders. All 24 displaced calls fail raw equality despite passing masked comparison.
- Runtime logs: [Local build and tests](offline.log). No capture or probe execution. No hosted or repository-wide pass claimed.

The entry crate uses Rust 2021, rustc 1.95.0, opt-level 3, ThinLTO,
checked overflow and tikv-jemallocator 0.6.0. The path dependency keeps
its existing edition 2024. The comparison covers text only. It leaves
LSDA, unwind metadata, vector ABI portability, writer calls and full
state-root equivalence open.

```sh
p=research/work-items/RE-009-node115-abci-reduction-placement
python3 -B "$p/rebuild.py" --rebuild
python3 -B -m unittest -v tests/test_abci_reduction_placement_115.py
python3 -B -m unittest -v tests/test_abci_i3923_relocations_115.py
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path src/node115-abci/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
