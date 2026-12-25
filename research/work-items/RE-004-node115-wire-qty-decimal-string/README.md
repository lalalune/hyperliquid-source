# RE-004 (issue 3908): node 115 `l1/src/wire_qty.rs:29:48` decimal-string helper, complete-FDE byte match

**Status: partial identity evidence.** One complete `.eh_frame` `.text` FDE of the `assets` component
(`0x41c57f0..0x41c5b83`, 915 B, with LSDA) is reproduced relocation-qualified from clean-room Rust.
The `assets` `identity` gate stays `false`.

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Toolchain: `rustc 1.95.0 (59807616e 2026-04-14)`, `--release --target x86_64-unknown-linux-gnu --offline --locked`,
  `opt-level=3`, `overflow-checks=true`, `lto="thin"`, `codegen-units=256` for `hl_wq115_l1`,
  `RUSTFLAGS='-C save-temps'` only to keep post-ThinLTO objects.
- Dependencies (locked in `harness/Cargo.lock`): `rust_decimal =1.36.0` (the version other node 115 packets
  already pin, see `RE-002-node115-rust-decimal-arithmetic-link`) and `tikv-jemallocator =0.6.0` as global allocator.

## Result

| Window | Target | Bytes | Raw-equal | Relocation bytes | Non-relocation diffs |
|---|---|---:|---:|---:|---:|
| `node115-re004-wireqty-assets-41c57f0` | `0x41c57f0..0x41c5b83` | 915 | 867 | 48 (12 relocations) | 0 |

Reconstruction (`harness/l1/src/lib.rs`):

```rust
pub fn wire_qty_to_string(raw: u64) -> String {
    let raw: i64 = raw.try_into().unwrap();
    Decimal::new(raw, 8).normalize().to_string()
}
```

## Observations (binary-backed)

- `test rsi,rsi; js` sends negative-as-i64 inputs to `unwrap_failed` (GOT `0x64df6a0` -> `0x1680c30`) with
  message length `0x2b` (43, `called Result::unwrap() on an Err value`) and Location `0x6482050`, whose
  RELATIVE relocation points at `0x43e2bd` = `l1/src/wire_qty.rs` (len 18), line 29, column 48.
- Eight unrolled divide-by-10 steps with flags constants `0x80000` .. `0x10000` and a zero short-cut that clears
  flags: rust_decimal `normalize` inlined from scale 8; the `hi` word is stored as constant 0.
- `Formatter` options word `0x60000020` and `<Decimal as Display>::fmt` through GOT `0x64e95c8` -> `0x5c449c0`;
  the error path calls `unwrap_failed` with length `0x37` (55, ToString message) and Location `0x6482128` ->
  `alloc/src/string.rs` line 2916 column 14.
- The landing pad frees the partial `String` with `(ptr, cap, 0)` through GOT `0x64df4a0` -> `0x635de30`, a C
  function (`endbr64; cmp rsi,0x1000; ... test edx,edx`) consistent with jemalloc `sdallocx`. Building with the
  system allocator gives a 911 B body (`free(ptr)` drop); with `tikv-jemallocator` the body is 915 B and matches.
- Compiled relocations (12): Display::fmt (GOTPCREL), unwrap_failed x2 (GOTPCREL), `_rjem_sdallocx` (GOTPCREL),
  `_Unwind_Resume` (PLT32) and seven anon `.rodata`/`.data.rel.ro` PC32 references (messages, Locations,
  Debug vtables, String-writer vtable), at the same offsets as the target's RIP-relative operands.

## Inferences

- The original source calls `Decimal::new(x, 8).normalize().to_string()` on a value converted with a fallible
  `u64 -> i64` conversion. The column-48 Location suggests the `unwrap()` sits mid-line in a longer expression,
  so the exact source spelling (for example `i64::try_from(x).unwrap()`) is not determined by these bytes.
- The scale 8 matches the 1e-8 wire quantity convention used elsewhere in `assets`.

## Unknowns / not covered

- The function name and caller set are not recovered; `wire_qty_to_string` is a descriptive name.
- Only `.text` bytes are compared by the verifier. CFI/LSDA bytes and the referenced `.data.rel.ro` records are
  checked by hand above.
- This is one FDE; the `assets` `identity` gate is unchanged.

## Verification

```sh
python3 research/work-items/RE-004-node115-wire-qty-decimal-string/census.py --verify
python3 research/work-items/RE-004-node115-wire-qty-decimal-string/census.py --verify --rebuild
python3 -m unittest tests.test_assets_wire_qty_decimal_string_115 -v
(cd research/work-items/RE-004-node115-wire-qty-decimal-string && sha256sum -c MANIFEST.sha256)
```

No captured executable was run. License: MIT for the new code and text.

## Offline rebuild and operand content (2026-12-19)

- Reproducibility: the harness took rust_decimal 1.36.0 and jemalloc from a local crates.io cache, so census.py --rebuild failed on a machine without that cache ("no matching package named rust_decimal"). harness/Cargo.toml now patches every crate to sources vendored in the repository. harness/rust_decimal-shim is a manifest-only package: it compiles the unmodified rust_decimal 1.36.0 sources at src/hl-node/vendor/rust_decimal-1.36.0 with the std feature and without the optional dependencies (borsh, serde, rkyv, ...), which are not vendored. Its build script writes empty crate docs in place of the README conversion. The Cargo.lock is reduced to those path packages. The rebuild reproduces the committed body (bodies.bin unchanged).
- Operand content: the operand-content audit (tools/operand_audit_115.py) found that the unwrap reported l1/src/lib.rs:19:35, while node 115 reports l1/src/wire_qty.rs:29:48. The function now lives in harness/l1/src/wire_qty.rs with its unwrap on line 29, column 48. The body is unchanged and the audit passes.

The log is at the end of offline.log. Byte counts are unchanged.

