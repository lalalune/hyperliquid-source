# RE-012 / Issue #3911 · IP permit registry promotion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b2e0fbe83da214435193396931804cbf71e77480. This packet follows
the small registry's transition to a tree from its existing entry routine.
All addresses are ELF VAs. Analysis used only static reads of the capture.

## Observations

In the entry function at 0x476bf70 the miss path at 0x476c061 tests the
result, compares the count at +24 to 63 and branches around conversion
when it is at most 63. The direct call at 0x476c0a5 lands at 0x4765e70.
Following the corresponding Rust object relocations gives the following
complete FDE and STT_FUNC pairs. Names are inferred from the Rust build.

| Start | Role | Length | Raw equal | Bound operands | Equal LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x4765e70 | BTreeMap from_iter | 420 | 381 | 12 | 48 |
| 0x475f320 | bulk_push | 1634 | 1528 | 27 | 88 |
| 0x475cab0 | pending nested Option drop | 32 | 28 | 1 | 0 |
| 0x475cb90 | DedupSortedIter drop | 90 | 72 | 5 | 28 |

The four-codegen-unit driver retains the old 419-byte result with a
direct driftsort_main call (PLT32 field at +362). Compiling the same
admission module as a library with 16 units and a separate retaining
driver produces a GOTPCREL field at +363. The target slot 0x64eb158
resolves to 0x476c860. These builds establish one sufficient compilation
arrangement. The original workspace boundaries remain unknown.

[The verifier](verify_promotion.py) checks all 45 four-byte compiler
relocations against independently decoded target destinations. It checks
GOT pointees, the unwind stub and import, two assertion strings, and
three full Location records including the rustc path to btree/node.rs.
No other bytes are masked. All 1,996 remaining positions agree.
[Source bytes](rebuilt.hex) are extracted before linking. No target
operands are written to them. Supporting function comparisons and the
419-byte control are stored separately and receive no window credit.
The four windows are rust-alloc and rust-core specializations. No
first-party coverage, complete call graph or identity gate is inferred.

## Behavioral interpretation

Promotion preserves the semaphore owners carried by the pairs.
[The integration test](../../../src/net-utils/tests/ip_registry_promotion.rs)
holds 64 distinct keys across a duplicate request, then grows to 128
with live permits. It checks Arc identity after release and reacquisition
and the global count after every rejected request. The test addresses
the internal typed map. Socket address conversion is a separate step.
The existing implementation already takes this path. Its behavior
required no change.

## Evidence

- Change types: non-ui.
- Proof of change: [Raw comparisons and bindings](records.json) and [corruption controls](../../../tests/test_transport_a_promotion_115.py).
- Test results: [Offline log](offline.log) includes two rebuild comparisons and selected Rust test output.
- Runtime logs: [Offline checks](offline.log) only. Neither captured executable nor the retaining driver was run.

Reproduce from the checkout root in a fresh directory. The
[pool build](../RE-012-i3911-a-pool/rebuild.py) provides the edition
2021 module, observer and locked dependencies. Both drivers use
rustc 1.95.0, opt-level 3, ThinLTO, overflow checks and tikv-jemallocator
0.6.0. Cargo tests run separately under the crate's test profile.

```sh
d=research/work-items/RE-012-i3911-a-promotion
w=$(mktemp -d work/promo.XXXXXX)
python3 -B research/work-items/RE-012-i3911-a-pool/rebuild.py "$w"
bash "$d/rebuild.sh" "$w"
python3 -B "$d/verify_promotion.py" "$w"
python3 -B -m unittest discover -s tests -p test_transport_a_promotion_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features async-tcp,tokio-permits
python3 tools/byte_window_overlaps.py
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
```
