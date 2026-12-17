# RE-015: node #115 LimitedDisplay Debug formatters for bool, f64 and u64 fields (relocation-qualified rebuild)

- Issue: #3909 (found from the constants lane: siblings of 0x41ca780, credited in RE-015-node115-par-filter-map-warning).
  Component allocation: `foundation` (inferred: `LimitedDisplay` is the node115-base bounded writer; the instantiating
  crate is not observed, and neighbouring windows in this region are attributed to abci). Not credited to constants.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: three complete `.eh_frame` FDEs of 120 B each: `0x41ca300`, `0x41ca580` and `0x41ca700`. Static analysis only.

# Result

`harness/` (MIT; `pfm` crate with the repository LimitedDisplay source and one function that formats a `bool`, an `f64` and a
`u64` with `{:?}`; rustc 1.95.0, ThinLTO, jemalloc, `codegen-units = 256`, v0 symbol names, `-Wl,--emit-relocs`) links
three `<LimitedDisplay<&T> as Debug>::fmt` monomorphs. `ours.bin` holds them back to back (offsets in `records.json`).

| Node FDE | Field type | Raw-equal | Relocation fields | Inner callee (+26), masked-equal to the harness |
| --- | --- | ---: | ---: | --- |
| `0x41ca300` | `&bool` | 101/120 | 5 | `0x46dd360`, 53 B, `<&bool as Debug>::fmt` (registered rust-core window) |
| `0x41ca580` | `&f64` | 101/120 | 5 | `0x46dc810`, 127 B, `<&f64 as Debug>::fmt` (registered rust-core window) |
| `0x41ca700` | `&u64` | 101/120 | 5 | `0x46dcde0`, 421 B, `<&u64 as Debug>::fmt` (registered rust-core window) |

Every byte outside the linker-emitted fields is equal (`byte_progress.compare` reports `relocation_qualified`). The other four
targets of each body (writer vtable `0x6482698`, template `0x43b857`, `core::fmt::write` GOT slot, `[...]` literal) are the same
addresses as in the credited formatter `0x41ca780`. `verify.py` also compares every `.rodata` operand of the outer and inner
bodies with the harness bytes: the template, `[...]`, `true`/`false`, the two-digit and hex digit tables, `0x`, and the three
f64 constant-pool words. All are equal.

# Observations and limits

- The three bodies differ from each other and from `0x41ca780` only in the inner callee field; the inner callee type is
  what identifies the field type. `&u64` and `&usize` produce identical code, so `0x41ca700` and `0x41ca780` may be either type.
- The harness function and its argument names are labels. Which node diagnostics use these three formatters is not examined.
- Newly registered windows in `research/byte-windows/fp-foundation.json`: `node115-foundation-limited-display-debug-bool-41ca300`,
  `node115-foundation-limited-display-debug-f64-41ca580`, `node115-foundation-limited-display-debug-u64-41ca700`.

# Replay

```sh
python3 research/work-items/RE-015-node115-limited-display-primitives/verify.py --check     # no compiler needed
python3 research/work-items/RE-015-node115-limited-display-primitives/verify.py --build     # cargo +1.95.0, vendored registry
python3 -m unittest tests/test_foundation_limited_display_primitives_115.py
```
