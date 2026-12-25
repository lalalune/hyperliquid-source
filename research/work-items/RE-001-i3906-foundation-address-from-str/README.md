# RE-001 `#3906` · Foundation `Address::from_str` (`0x150d640..0x150d941`, `769 B`)

- **Component ID:** `foundation` (`#3906`)
- **Target release and full SHA-256:** Linux x86-64 `hl-node` `#115` (`artifacts/node/115/hl-node`, `105,896,032` bytes), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Source / reference:** Clean-room MIT Rust (`#![forbid(unsafe_code)]`) in `harness/` using only repository-vendored crates (`src/node115-base`, `src/node115-base/vendor/anyhow-1.0.86`, `src/node-runtime/vendor/{autocfg-1.5.1,num-traits-0.2.19}`) compiled offline with `rustc 1.95.0 (59807616e 2026-04-14)` (`opt-level = 3`, `lto = "thin"`, `overflow-checks = true`)
- **Claim status:** Complete `.eh_frame` FDE byte-level reconstruction (`0` non-relocation differences) verified statically against `#115` `.text`. No captured node binary was executed.

## Question

Can the remaining uncovered `foundation` FDE at `0x150d640..0x150d941` (`769 B`, the sole uncovered FDE in `0x150c010..0x15121aa`) be reconstructed cleanly from first-party Rust source with `0` non-relocation differences?

## Binary Observations (`0x150d640..0x150d941`)

- Strips an optional `"0x"` prefix (`cmp edi, 0x7830`), then checks `s.len() < 40` (`0x28`), returning `Err(anyhow::Error::msg(format!("{}", LimitedDisplay(format_args!("string too short to be Address")))))` (`0x465c77`, length tag `0x3d = (30 << 1) | 1`, `LimitedDisplay` formatter `0x14ce760`, `alloc::fmt::format` via GOT `0x64df6e8`, `Error::msg::<String>` at `0x14cbdd0`).
- Splits at `split = s.len() - 40` via two separate `.get(..split)` and `.get(split..)` UTF-8 boundary checks (`0x150d68c` `<= 0xbf` and `0x150d72c` `< 0xc0`), each returning `Err(anyhow!("invalid Address"))` (`0x465c38`, len `0xf`, via `Error::msg::<&str>` at `0x14cbe40`).
- Validates `prefix.chars().all(|c| c == '0')`, returning `Err(anyhow::Error::msg(format!("{}", LimitedDisplay(format_args!("leading characters of Address string must be '0'")))))` (`0x465c47`, length tag `0x61 = (48 << 1) | 1`).
- Parses the 40-byte tail via `H160::from_str` (optional `"0x"` strip against `.rodata` `0x9400ac`, 20-byte `FromHexIter` loop calling `0x5c4dab0` via GOT `0x64e0b90`, trailing `iter.next().is_none()` check, converting `FromHexError` via `0x14ccab0`).

## Result

| Window ID | Component | Address Range | Bytes | Raw-Equal | Relocs | Non-Reloc Diffs |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `node115-fp-i3906-foundation-address-from-str-150d640` | `foundation` | `0x150d640..0x150d941` | `769` | `713` (`92.72%`) | `14` | `0` |

## Verification & Controls

- Deterministic double-build under empty `CARGO_HOME` with `cargo rustc --release --offline --locked`.
- `cargo test --offline --locked -p addr_lib`: `5 passed; 0 failed` (plain/prefixed/zero-padded valid addresses, short strings, non-zero leading prefix, mid-UTF-8-char-boundary split, invalid hex & nested `0x`).
- `4/4` single-byte binary mutation controls rejected by `byte_progress.compare`.
- `2/2` compiled source negative controls rejected (`bytes().all` vs `chars().all`, omitting outer `"0x"` strip).
- `0` overlaps across live `research/byte-windows/*.json`.

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -O -B research/work-items/RE-001-i3906-foundation-address-from-str/verify.py --check
(cd research/work-items/RE-001-i3906-foundation-address-from-str && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -O -B -m unittest -v tests/test_foundation_i3906_address_from_str_115.py
```
