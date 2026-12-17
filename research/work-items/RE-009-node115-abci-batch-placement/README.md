# RE-009 / Issue #3923 · ABCI state.rs:340 group boundaries

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `2f45eaf921acf3e923fe10b389ceaf787af9cb05` plus this change.
All addresses are ELF VAs. Can the three exact-length group functions be
reproduced without reading their own relocation operands?

## Evidence

- Change types: non-ui
- Proof of change: Two Rust 2021 builds of the [live iterator](../RE-009-node115-abci-hash-batch-identity/live/src/main.rs) and [owned group](../RE-009-node115-abci-group-identity/batch.rs) reproduce both previously registered object bodies. [Placement](verify.py) takes the three complete FDEs from 719/794 to 794/794 equal bytes. The [serial group iterator](../../../src/node115-abci/src/actions/prepare.rs) exposes the original batch borrow and consumes each group on demand.
- Test results: [Offline log](offline.log) covers two builds, 109 integrated crate tests passed with one ignored host LZ4 fixture, 14 focused Python tests and both historical comparisons. No full repository suite or hosted CI pass claimed.
- Runtime logs: [Compiler symbols, relocations and differences](records.json), [unplaced objects](source.bin), [placement output](linked.bin) and [offline checks](offline.log). Only locally authored tests ran. The captured ELF and compiler probes were never executed.

## Observations

| Start | FDE | Bytes before | After | Collector | First call in collector |
| --- | --- | ---: | ---: | --- | --- |
| 0x229b760 | 0x10ea898 | 273 | 302 | 0x2ccda40 | 0x2a6d9d0 |
| 0x5618890 | 0x135f858 | 223 | 246 | 0x564bc00 | 0x5b5c380 |
| 0x5618990 | 0x135f894 | 223 | 246 | 0x564b740 | 0x5b5c2d0 |

At 0x229b774 the iterator checks its end. At 0x229b77a it advances by 32
before checking the capacity niche and comparing lengths at 0x229b7c5.
The two closures load the same pair of lengths at group +24 and batch +16.
The first returns the collected vector at +8 and stores the original batch
pointer at +0 at 0x561892b. [Rust tests](../../../src/node115-abci/tests/prepare_action_group.rs)
exercise the distinction between an empty group and exhaustion, the consumed
mismatch on unwind, payload ownership and skipped prior errors. Resuming after
catching a panic is a local control. Native caller recovery is unknown.

## Inferences and limits

Each object has eight four-byte RELA fields with addend -4. The value is the
selected destination minus the field VA minus four. PC32 selects the state.rs
340:21 Location. The earlier and later copies are assigned to the live and
slow groups in address order. PLT32 selects collection, two drops and unwind
resume. GOTPCREL selects the unique slot for the previously matched assertion
at 0x167bbb6 and two references to cleanup panic. All three collectors agree
on the last two calls. The PLT import is checked independently. The nearest
previously matched input and output drop specializations are used for each site.

The collector search scans all 427- and 446-byte FDEs for first calls to the
three known Rayon specializations from the [group analysis](../RE-009-node115-abci-group-identity/README.md).
The two slow collectors are distinguished by a local ordering hypothesis.
The next direct dispatches after the wrapper calls in 0x5b38500 and 0x5b3a2d0
are 0x59ef4b0 and 0x59ef1d0. Their VA ranks predict the respective producer
ranks. This rule was developed with prior knowledge of the call graph. It
does not establish a general linker order or unique semantic pairing.
All three held-out functions can be zeroed without changing any prediction.
Swapping collectors fails raw comparison. Every single-field corruption
survives the old mask and fails the raw check. No masks remain after placement.

The [earlier link audit](../RE-009-node115-abci-hash-batch-identity/links.py)
failed before registration because a replacement assertion at 0x167bbb6 had
a different source digest. The new iterator placement also replaces a source
digest. The audit now compares the original archived objects directly, pins
the historical link table and checks the current destination bounds and
comparison levels. Historical IDs and counts remain unchanged.

These three existing windows count once each. The two payload models, the
serial adapter and the collector ordering do not prove all concrete types,
scheduling, exception metadata, vtables or whole-component coverage.
The capture profile also emitted a 304-byte Map::next in exploration.
Only the complete 302-byte advance specialization is used for the live site.
Next resolve the 445 versus 446 byte collector difference recorded by the
group analysis. No milestone or whole-component denominator change.

## Reproduce

Run from the root with Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e 2026-04-14) and the cached live probe lock (Rayon 1.12.0,
tikv-jemallocator 0.6.0). Both selected compilations use edition 2021,
opt-level 3, ThinLTO, checked overflow and import limit 250. Codegen units
are 256 for advance and 11 for inspect. The two builds share locked dependencies.
The existing integrated manifest retains its own edition and dependencies.

```sh
p=research/work-items/RE-009-node115-abci-batch-placement
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/verify.py"
make index fde-index
python3 -B -m unittest -v tests/test_abci_{batch_placement,visitor_placement,restore_placement,closure}_115.py
cargo +1.95.0 test --offline --locked --target-dir work/abci-test --manifest-path src/node115-abci/Cargo.toml
python3 -B research/work-items/RE-009-node115-abci-hash-batch-identity/links.py
python3 -B research/work-items/RE-009-node115-abci-checkpoint-execution/verify.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Replay of the restored #3923 comparison

Upstream `da71e1739` restored the [139-window comparison](../RE-009-i3923-abci-relocations/).
With the new placements its verifier skipped the new evidence paths and failed
the placed.bin check. With the upstream registry alone the report check failed
on Python 3.12.3 because the archive was produced on 3.14.10. The verifier
now overlays prior candidate fields on the original window identity and rejects
changes to bounds and target identity. It reuses the exact pinned archive hash
for staging only when every byte of the report agrees after accounting for the
Python version. New writes retain the live environment. Both original binary
streams and all three rejected predictions remain unchanged.

[Replay log](prior-replay.log) covers the original comparison and its staged
registry. This historical comparison supplies no additional window credit.
