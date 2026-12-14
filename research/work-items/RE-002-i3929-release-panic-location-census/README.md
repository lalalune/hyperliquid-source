# RE-002 · Node #115 `.data.rel.ro` `core::panic::Location<'static>` Census & First-Party Source Lower Bounds

Issue #3929 (Node #115 acceptance audit — Release Requirements #1, #2, and #4: `.data.rel.ro`/`.rodata` structural closure and binary-backed first-party & `z_forks` source-file scope census).
Target: Linux x86-64 hl-node #115, 105,896,032 bytes, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

How much of node #115's `964,136`-byte `.data.rel.ro` section consists of 24-byte Rust `core::panic::Location<'static>` structs (`[file_ptr, file_len, line, col]`), and what binary-backed lower bound on source file count, panic/assert site count, and minimum lines of code (`sum(max_line)`) do those records establish across all 8 first-party crates and all 8 `z_forks` crates?

Measured directly from authenticated `artifacts/node/115/hl-node` by [location_audit.py](location_audit.py) and preserved in [records.json](records.json):

- **Total `core::panic::Location<'static>` structs decoded:** **8,475** structs = **203,400 bytes (`21.0966%` of `.data.rel.ro`)**, accounting for **`8,475 / 20,328` (`41.6913%`)** of all `.data.rel.ro -> .rodata` pointers!
- **100.00% file classification (`808 / 808` unique `.rs` files, `0` unclassified):** matches the exact `859 - 51 C++ = 808` Rust source files from `RE-002-i3929-release-got-rodata-data-audit`.

| Source bucket | Unique `.rs` files | `Location` structs | Min total LOC (`sum(max_line)`) |
| --- | ---: | ---: | ---: |
| First-party workspace (8 crates) | 180 | 1,359 | **47,998** |
| Private forks (`z_forks`, 8 crates) | 47 | 712 | **14,861** |
| Vendored crates (`z_vendor`, 131 crates) | 459 | 5,101 | **210,240** |
| Rust 1.95.0 sysroot & `/rust/deps/` | 122 | 1,303 | — |
| Unclassified (`other`) | **0** | **0** | — |
| **Total** | **808** | **8,475** | — |

### Per-crate first-party binary-backed scope (`180` `.rs` files, `1,359` sites, `47,998` min LOC)

Complete per-file `(sites, min_line, max_line)` inventory for all 180 first-party `.rs` files and all 47 `z_forks` `.rs` files is recorded in [records.json](records.json), including the densest first-party files (`base/src/lu.rs`: 84 sites / max line 386; `node/src/hl_node.rs`: 81 / 494; `l1/src/qtys/mod.rs`: 66 / 848; `node/src/node.rs`: 57 / 1,030; `l1/src/spot_meta.rs`: 22 / 1,206).

## Controls and limits

1. Pure-Python scanner ([location_audit.py](location_audit.py)) authenticates `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) in place without executing the captured binary.
2. **Negative & corruption controls** (`location_audit.py --self-test` and `tests/test_audit_i8595_panic_location_census_115.py`): rejects altered `Location` count, altered unique `.rs` file count, unclassified `other` file, altered first-party file count, altered `z_forks` site count, and altered target SHA-256 (6/6 fail closed).
3. **Limits:** `max_line` is strictly a lower bound (source files with zero panic/track_caller sites do not emit `Location` records, and trailing lines after the last panic site are unseen). This census does not claim complete line counts or close any component `identity` gate.

## Offline replay

```bash
p=research/work-items/RE-002-i3929-release-panic-location-census
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/location_audit.py" --self-test
python3 -m unittest -v tests/test_audit_i8595_panic_location_census_115.py
```

Raw replay output is preserved in [offline.log](offline.log).
