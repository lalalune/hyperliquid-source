# RE-002-node115-data-equal-functions

Target: node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue: #11363. Task list: `../RE-002-node115-data-objects/unregistered.tsv` (570 functions, 247,448 bytes).

## Result

21 windows, 9,820 bytes, 9,558 raw-equal, in `research/byte-windows/data-equal-functions.json` (ids `data-equal-<address>`).
The other 549 listed functions were registered by other packets after the list was made
(harness-rematch-01/02/03, exact-copies, exact-copies-differing-callees, fp-foundation, fp-l1-shared, small-deps-p01),
or overlap such a window. `windows.json` lists them under `skipped_addresses`. Nothing was registered twice.

| Component | Dependency | Owner basis | Windows | Bytes |
| --- | --- | --- | ---: | ---: |
| foundation | rust-core | lead masked-twin | 3 | 252 |
| foundation | rust-std | lead library-location | 2 | 224 |
| foundation | vendored-crates | compiled symbol of alloy-eips, which has panic locations in #115 | 2 | 8,216 |
| foundation | vendored-crates | lead callers-dependency | 2 | 332 |
| foundation | vendored-crates | lead symbol-order | 1 | 453 |
| foundation | vendored-crates | lead vtable-sibling | 1 | 23 |
| foundation | vendored-crates | proved crate-location | 10 | 320 |

Owners come from `RE-001-node115-function-owners/owners.tsv.gz` (class and rule in the column). Two copies of
`alloy_eips::eip4844::fake_exponential` (0x14258d0 and 0x430b930, 4,108 bytes each) have no owner there: the only
Location they load is core's. They are given to `vendored-crates` because their whole body equals the one compiled from
alloy-eips 2.5.0 in `RE-002-node115-vendor-census/build2` (the panic locations of #115 fit alloy-eips 2.1.1, see
`../RE-002-node115-data-objects/crate-releases.json`). That is a lead from the compiled symbol, not a type in #115.

## Method

`../RE-002-node115-data-objects/build.py` rebuilt 18 committed harnesses with `DOBJ_KEEP` naming the 570 addresses.
Its `compare.py` pairs a compiled function with a node FDE of the same length that is equal outside relocation fields.
It keeps the compiled body only when every data relocation reaches a node object equal to the compiled object
(`EQUAL`), with at least one such reference in each of the 21 functions.

`register.py --write` reads those kept bodies. It drops functions that overlap a registered window, recomputes
`tools/byte_progress.compare` with every relocation of the compiled function, and checks that each call goes to an FDE
start and each GOT load to `.got`. Calls are not required to reach the same callee: copies of one compiled body that
call different copies count as raw-equal, as the owner decision of 2026-12-17 allows. The labels give the harness
symbol, not a #115 type name.

## Reproduce

```
python3 research/work-items/RE-002-node115-data-objects/build.py <tags>    # with DOBJ_KEEP=<file of addresses>
python3 research/work-items/RE-002-node115-data-equal-functions/register.py --write --verify
python3 research/work-items/RE-002-node115-data-equal-functions/register.py --register
python3 research/work-items/RE-002-node115-data-equal-functions/register.py --verify     # offline, no build
python3 -m unittest tests.test_node115_data_equal_functions
```

`--verify` rechecks every body and target digest, the FDE extent and the comparison, with a flipped-byte control.
The test also checks that a dropped relocation, a window moved by one byte and a changed body byte all fail.

## Limits

These windows prove code bytes and the bytes of the data objects they reference. They do not prove the source
type names, link order or inlining decisions of #115 beyond the compared bodies.
