# RE-002 #11389 · base lock-site name formatter at 0x1508b00 (1 relocation-qualified window, partial)

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Vendored-crates part 1 (issue #11389); the function is first-party (`base`), so the window is tagged component
`foundation` with no dependency tag. No gate change.

This packet registers **1 relocation-qualified window, 767 bytes** (698 raw-equal bytes; it is not raw-equal in full
because it holds relocation fields: 5 callee-equal, 3 callee-not-in-build, 8 data-equal, 1 data-not-in-build,
1 location-equal, as match.py reports in `offline.log`).

| #115 | bytes | function |
|---|---|---|
| 0x1508b00 | 767 | `base::lock_site_name(CodeLocation) -> String` (name inferred) |

The part-list label (hl_nes_lib `Hash` Deserialize) names a neighbouring window, not this function.

## Observations (from #115)

- No direct caller. The function is reached through GOT slot 0x64e0b00 from six call sites: 0x16eeaf1, 0x2502486,
  0x477cc06 and 0x477cf4b (transport delay report, window at 0x477cb30), 0x5ab1d1f (net_utils ProfiledMutex::new
  0x5ab1ce0) and 0x5ab214a. RE-012-node115-profiled-mutex-site-constructors already describes it as the
  "{}:{}" name formatter and uses a stand-in for it.
- Body: a fmt::Arguments with template bytes `c0 01 3a c0 00` (`{}:{}`) at 0x434571 and two `<&T as Display>::fmt`
  arguments (0x15ebbc0 for the file `&str`, 0x15eb990 for the `u32` line) written into a fresh `String` through
  `core::fmt::write`; the error path is the `ToString` panic "a Display implementation returned an error
  unexpectedly". Then a copy of the bytes with every `/` (0x2f) replaced by `:` (0x3a): the SIMD constants at
  0x451b60 / 0x451f20 are 16 x `/` and 16 x `:`. That is the ASCII fast path of `str::replace(char, &str)`.

## Source and build

`harness/` is the `base` crate of RE-002-i3929-p01-crit-msg-rmp-encoders with the synthetic `pad` module removed,
`codegen-units = 16`, and this source appended to `src/lib.rs` (called once from `main`):

```rust
pub struct CodeLocation { pub fln: &'static str, pub line: u32 }   // as src/node115-base/src/lock_id.rs
impl std::fmt::Display for CodeLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { fln, line } = self;
        write!(f, "{fln}:{line}")
    }
}
pub fn lock_site_name(loc: CodeLocation) -> String { loc.to_string().replace('/', ":") }
```

rustc 1.95.0, ThinLTO, jemalloc through `alloc_dep`, crate versions as in `harness/Cargo.lock`. The body is
compiled from this source; no relocation value was taken from #115. A sweep over the same harness (sweep.sh, raw output in sweep.log; it used a permissive survey packet that is not
committed, with the remaining part-list addresses as its only list) gave the same 767-byte window at codegen-units 2 with
the pad module, 4 and 16, and none at codegen-units 1 or 2 without the pad module.

## Inferences and limits

- The function name and the exact Display impl are inferred; another source with the same MIR (for example
  `format!` would differ: it panics with another message) is not excluded. The `CodeLocation` layout is the one
  already in `src/node115-base/src/lock_id.rs`.
- Unwind and the callee bodies are not compared here.

## Reproduce

`bash research/work-items/RE-002-i3929-p01-lock-site-name/regen.sh` from the repository root (about one minute).
`offline.log` is the raw output of that script.
