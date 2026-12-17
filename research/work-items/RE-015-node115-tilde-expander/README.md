# RE-015: node #115 tilde path expander 0x1500c10 (relocation-qualified rebuild)

- Issue: #3909 (RE-015 constants lane; STATIC_CONFIG consumer). Component allocation: `foundation` (inferred: a
  shared path helper reached through GOT slot `0x64e0948` by callers in several components, see RE-001 cache-read
  routing and RE-009 sidecar reader; it shares its force vtable and `<String as Display>` copy with the aws_build arm
  of the foundation binary path selector, RE-015-node115-binary-path).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Scope: one complete `.eh_frame` FDE, `[0x1500c10, 0x1500d1a)`, 266 B. Static analysis only; the node was never executed.

## Result

`harness/` (MIT; a copy of the RE-015-node115-binary-path harness plus one function in its `awsb` crate; rustc 1.95.0,
ThinLTO, jemalloc, `codegen-units = 256`, linked with `-Wl,--emit-relocs`) produces a 266-byte `awsb::expand_tilde`.
Against the node body: **225/266 bytes raw-equal; every other byte lies inside the 11 linker-emitted `.rela.text`
fields** (`byte_progress.compare` reports `relocation_qualified`). No other FDE of the same size is masked-equal
(no twins). [records.json](records.json) lists every external operand and how it was checked: the `{}/{}` rustc
format template is byte-equal to the harness, the force vtable `0x63fc070` is listed in RE-015
static-config-force-instances, the force Location decodes to std `once.rs:219:20`, and every GOT destination is
STATIC_CONFIG, memcpy (GLOB_DAT) or a registered window.

Reconstructed shape (the function and crate names are labels chosen here):

```rust
pub fn expand_tilde(path: &str) -> String {
    path.strip_prefix("~/").map_or_else(|| path.to_string(), |rest| format!("{}/{}", STATIC_CONFIG.home_dir, rest))
}
```

## Observations (binary-backed)

- Entry compares `len >= 2` and the first two bytes with `0x2f7e` (`"~/"`); the matched arm advances the pointer
  first (`add r15, 2`) and then the length (`add r14, -2`). The fallback copies `path` into a new allocation.
- The format reads STATIC_CONFIG field `+0` (the home field, also described in RE-001-node115-foundation-restart)
  through `<String as Display>` `0x14fcb40` and the rest through `<&str as Display>` `0x15ebba0`.
- The same force vtable `0x63fc070` / Location `0x63fc008` and Display copy `0x14fcb40` are used by the aws_build
  arm of `0x1564870`, so the two are modelled in one crate; the same harness still builds a 699-byte `binary_path` that is masked-equal to
  RE-015-node115-binary-path/ours.bin over its 30 relocation fields (raw bytes differ only there, as the link layout moved).

## Inferences and limits

- The exact combinator is inferred from codegen only: `map_or_else` is the only spelling tried that gives the node
  instruction order. Plain `match`/`if let`/`map().unwrap_or_else` spellings give 266 B with the two `add`s swapped
  (67/68 instructions); `&rest` gives 273 B; `starts_with` + `get_unchecked` gives 274 B. These negative results are
  rebuilt by [variants.py](variants.py) and logged in [offline.log](offline.log). `codegen-units = 16` gives the same
  instruction sequence here.
- Function, crate and field names are labels; only the field offset (+0 of STATIC_CONFIG) and the strings are observed.
- No claim about the callers. This packet credits one window only (newly registered:
  `node115-foundation-tilde-expander-1500c10` in `research/byte-windows/fp-foundation.json`); it is foundation work
  found from the constants lane and is not credited to constants.

## Replay

```sh
python3 research/work-items/RE-015-node115-tilde-expander/verify.py --check     # no compiler needed
python3 research/work-items/RE-015-node115-tilde-expander/verify.py --build     # cargo +1.95.0, vendored registry
python3 research/work-items/RE-015-node115-tilde-expander/variants.py           # negative results
python3 -m unittest tests/test_foundation_tilde_expander_115.py
```
