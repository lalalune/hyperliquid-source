# RE-012 · #3921 · Five `info-api` profiled-lock read closures (Batch 1)

Component `info-api`. Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and clean-room Rust 1.95.0 compilation only; `hl-node` is never executed.

## Result

| Closure | Extent | Bytes | Raw-Equal | Non-Reloc Diffs | LSDA | Callers | Reader |
|---|---|---:|---:|---:|---|---|---|
| `r_2a4a560` | `0x2a4a560..0x2a4ac50` | 1,776 | 1,581 | 0 | `0x252a28` (identical) | `0x29bb6fa`, `0x29bbe9e` | `0x235d840` |
| `r_2a389f0` | `0x2a389f0..0x2a391a8` | 1,976 | 1,782 | 0 | `0x251d5c` (identical) | `0x29d3e59`, `0x29d4662` | `0x2b91db0` |
| `r_2a588d0` (`outcomeTemplates`) | `0x2a588d0..0x2a59152` | 2,178 | 1,986 | 0 | `0x253518` (identical) | `0x29ce7f9`, `0x29cf002` | `0x2ee5920` |
| `r_2a58040` | `0x2a58040..0x2a588ce` | 2,190 | 1,994 | 0 | `0x2534a8` (identical) | `0x29b1d99`, `0x29b25a2` | `0x2382fa0` |
| `r_2a3c600` (`allBorrowLendReserveStates`) | `0x2a3c600..0x2a3cea7` | 2,215 | 2,022 | 0 | `0x252028` (identical) | `0x29ca519`, `0x29cad22` | `0x2cfcc30` |
| **Total** | **5 complete FDEs** | **10,335** | **9,365 (90.6%)** | **0** | **5/5 identical** | **10/10 verified** | |

## Semantics & Assumptions

- Reconstructs five `info-api` lock-scope closures under `Lock<S>::compute_read` (profiled `parking_lot::RwLock`, 3.0s reporting threshold, plain load of waiting-writer stamp at `+0x118`, untracked fast path).
- `0x2a4a560` reads `Lock<Vec<[u64; 15]>>` (0x78-byte rows) with two reference arguments `(a, b)` passed alongside `slice::Iter` to `0x235d840`.
- `0x2a389f0` reads `&Chain` via `0x2b91db0`, returning an 80-byte owned reply whose direct out-of-line drop glue (`0x29f09e0`) is called directly on unwind.
- `0x2a588d0` (`outcomeTemplates`), `0x2a58040`, and `0x2a3c600` (`allBorrowLendReserveStates`) iterate `L1Map<K, V>` (`Ring(VecDeque)` / `Tree(BTreeMap)`) at chain offsets `+0x1f8` (stride `0x98`), `+0x1588` (stride `0xd0`), and `+0x6c8` (stride `0xb8`, paired with `&chain+0x90` and `chain`), feeding `0x2ee5920`, `0x2382fa0`, and `0x2cfcc30`.
- Out-of-line reader bodies, reply field internals, and sampler internals are modeled at their ABI/layout boundary. Linked placement remains open.

## Reproduce

```sh
p=research/work-items/RE-012-node115-agy-infoapi-profiled-reads-1
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
PYTHONDONTWRITEBYTECODE=1 python3 "$p/verify.py" --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 "$p/verify.py" --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_agy_infoapi_profiled_reads_1_115 -v
```
