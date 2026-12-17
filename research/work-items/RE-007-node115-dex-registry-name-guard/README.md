# RE-007 · Node #115 dex-registry name guard and state predicate (`0x434fae0`, 329 B)

- **Issue / component**: 3920, `dex-registry` (`Location` `l1/src/dex_registry/clearinghouses.rs:11:29`, VA `0x648b990`).
- **Target**: `artifacts/node/115/hl-node`, 105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates**: ELF64 virtual addresses; FDE extents from `make fde-index` (`work/index/node-115-fde.tsv`).
- **Toolchain**: `rustc 1.95.0`, `--edition=2021 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1`; `ext.rs` as an `rlib`, `main.rs` as `--crate-type=bin --emit=obj`. No crates.io dependencies, no byte transplantation.

## Bounded question

Can independently written Rust reproduce the unmatched closure-denominator FDE `0x434fae0..0x434fc29` (329 B) listed in `RE-007-node115-dex-registry-closure`?

## Result

| Window | Bytes | Raw-equal | Relocation bytes | Non-relocation diffs |
| --- | ---: | ---: | ---: | ---: |
| `0x434fae0..0x434fc29` | 329 | 295 | 36 (9 slots) | 0 |

Relocation-qualified: all 293 non-relocation bytes are equal. The 9 masked slots are the GOT callee `0x64e6a68`, the error drop glue `0x44e0810` (x2), the message string `0x7d3212`, the Debug vtable `0x648c5f8`, the `Location` `0x648b990`, GOT `unwrap_failed` `0x64df6a0`, GOT `0x64df4c0` and `_Unwind_Resume@plt`. Masked bytes are not proven equal; `offline.log` lists each target. Newly registered: this window was not in `research/byte-windows.json` or its shards before this packet.

## Observations (binary)

1. `name` (`rsi`, a `&String`): `len` (`+0x10`) is compared with `0x65`; `jb` goes to the main path, and the fallthrough writes error `0x158` holding the `&String` pointer.
2. GOT callee `0x64e6a68` gets `(sret, chs, ptr, len)` and returns a `0x70`-byte `Result` (Ok tag `0x1a2`). On error, the whole value is copied to the caller's return slot (`?`).
3. The Ok payload is a pointer; `[ptr+0x50]` indexes the clearinghouse Vec (`chs+0x8`/`+0x10`, stride `0x510`). Error `0x156` is built eagerly, dropped on the hot path and passed to `unwrap_failed` on the cold path (`ok_or(..).unwrap()`).
4. Result: `Ok((6, b))`, with `b = false` when `0 - f378` overflows (`jo`), else `f408 != 0x8000000000000001` (a niche value).
5. `mov rax, rbx` before return: the function is address-taken (C-like ABI returning the sret pointer).

## Inferences (codegen-constrained, not proven source text)

- The target keeps the comparison as `icmp ult len, 101` with the error block as fallthrough. Plain `len >= 101` / `len > 100` give `cmp 0x64; ja` (DIFF), and `!(len <= 100)` / `!(len < 101)` move the error block to the end (330 B). The committed guard `name.len().min(101) == 101` reproduces the target layout. It is a codegen-equivalent spelling (the real source may, for example, compare against a named constant through a helper); the exact source text is not known.
- `f408` is a 3-variant enum whose third (dataless) variant takes the niche value `0x8000000000000001`; its real variants are unknown.
- `L1Error` is modelled with structural drop glue only (no `Drop` impl); its real variants are unknown beyond tags `0x156`, `0x158` and the Ok niche `0x1a2`.

## Negative results

`negatives.py` rebuilds `main.rs` with four other guard spellings (output in `offline.log`): `len >= 101` and `len > 100` (329 B, DIFF), `!(len <= 100)` and `!(len < 101)` (330 B, DIFF). Earlier exploratory runs (not committed) also tried match ranges, let-else, `Err()?`, `then_some` and `get(100).is_some()`; all failed.

## Unknowns

- What the GOT callee `0x64e6a68` is (a name lookup returning a record with the pdi at `+0x50`); it is not matched here.
- The real field names and types behind `f378`/`f408`, and the meaning of the constant `6`.

## Verification

```sh
make fde-index
python3 research/work-items/RE-007-node115-dex-registry-name-guard/rebuild.py --self-test
python3 research/work-items/RE-007-node115-dex-registry-name-guard/negatives.py
python3 -m unittest tests.test_dex_registry_name_guard_115 -v
cd research/work-items/RE-007-node115-dex-registry-name-guard && sha256sum -c MANIFEST.sha256
```

Six corruption controls (binary digest, FDE bound, overlap, two non-relocation bit flips, shifted relocation mask) must all be rejected.

## Gate status

Partial identity evidence only: 1 FDE / 329 B newly registered for dex-registry. The `identity` gate stays `false`.
