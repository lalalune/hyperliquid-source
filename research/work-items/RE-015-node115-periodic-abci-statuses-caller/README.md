# RE-015: node #115 periodic ABCI state path pair (0x38d8240, 470 B), relocation-qualified rebuild

Issue 3909 (constants identity gate: STATIC_CONFIG consuming code references). Component of the window: **abci** (inferred, as its callee 0x38d8100).
Target `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node is never executed.

## Result

- FDE `0x38d8240..0x38d8416` (470 B). The harness function `statuses::periodic_abci_state_paths` (rustc 1.95.0, ThinLTO, jemalloc, linked with `--emit-relocs`) is 470 B.
  **379/470 B are raw-equal**, and every differing byte lies inside the 23 linker-emitted `.rela.text` fields (relocation-qualified). These 23 fields are exactly the node's 23 external operand fields.
- Newly registered window `node115-abci-periodic-abci-state-paths-38d8240` in `research/byte-windows/fp-abci.json`. Source `ours.bin`, relocations `records.json` `["relocations"]`. No node bytes are written into any credited file.
- This closes the caller that RE-015-node115-periodic-abci-state-path recorded as a negative result (best candidate there: 501 B). No masked-equal twins. `tools/byte_window_overlaps.py` prints nothing.

## Observed (node bytes; offline.log, records.json)

- GOT calls: `0x1629690` (now), `0x1629fb0` (offset add, returns Option<NaiveDateTime>), `0x38d8100` (GOT `0x64e9568`, the periodic ABCI state path, window `node115-abci-periodic-abci-state-path-38d8100`) and `format_inner` twice.
- A None date panics with the 43-B literal `` Local time out of range for `NaiveDateTime` `` (Location `z_vendor/chrono/src/datetime/mod.rs:579:14`).
- STATIC_CONFIG (GOT `0x64e0918`, force vtable `0x646ea50`). Template `0x448b77` = `c0 06 "/data/" c0 00` with `cham_dir` (String Display `0x37be6f0`) and the promoted `&str` static `0x646ea00` -> `periodic_abci_state_statuses` (&str Display `0x46dd7f0`).
- Template `0x440e47` = `c0 01 "/" c0 01 "/" c0 00` with (that String, `Day` Display GOT -> `0x150ce90`, u64 Display GOT -> `0x1689420`). The node writes the inner String straight into its final stack slot and reuses the String Display pointer from r15.

## Source shape (inferred; harness/statuses/src/lib.rs)

```rust
pub fn statuses_dir() -> String { format!("{}/data/{}", global_constants::STATIC_CONFIG.cham_dir, PERIODIC_ABCI_STATE_STATUSES) }
pub fn periodic_abci_state_paths(height: u64) -> (String, String) {
    let day = liner_date::Day(chrono::Utc::now().naive_local().date());
    (abci_paths::periodic_abci_state_path(height, liner_date::Day(day.0)), format!("{}/{}/{}", statuses_dir(), day, height))
}
```

Two conditions are needed. (1) The directory comes from an inlined helper that names the constant itself, so the name stays a promoted static and the String is written in place.
(2) The function lives in a library crate. In the binary crate, ThinLTO internalises it and drops the sret `mov rax, rbx`.
abci_paths, liner_date and the global_constants stand-in are the RE-015 periodic-abci-state-path packet's harness crates, copied unchanged. The crate and helper names are placeholders.

## Negative and equivalent results (variants.py, logged)

| variant | size | instructions matched |
|---|---|---|
| committed | 470/470 | 105/105 |
| trait with associated `NAME` const and a default `data_dir()` | 470/470 | 105/105 (equivalent; not distinguishable from bytes) |
| helper `data_dir(name: &str)` called with the const | 495/470 | 99/105 (name built on the stack, `(ptr, 0x1c)`) |
| nested `format!`, no helper | 504/470 | 68/105 (inner String moved to a temporary) |
| previous packet candidate (binary crate, nested format!) | 501/470 | see RE-015-node115-periodic-abci-state-path records.json `caller_negative` |

## Unknowns

- The real helper name and whether it is a free function or a trait default (equivalent shapes above). Which crate owns 0x38d8100 and this caller.

## Reproduce

```
python3 research/work-items/RE-015-node115-periodic-abci-statuses-caller/verify.py --check   (no compiler needed)
python3 research/work-items/RE-015-node115-periodic-abci-statuses-caller/verify.py --build   (cargo +1.95.0, offline vendored registry)
python3 research/work-items/RE-015-node115-periodic-abci-statuses-caller/variants.py
python3 -m unittest tests.test_constants_periodic_abci_statuses_caller_115
```
