# RE-007 · Node #115 dex-registry per-perp fold (`0x294b8d0`, 407 B)

- **Issue / component**: 3920, `dex-registry` (`Location` `l1/src/dex_registry/perp_dex.rs:29:29`, VA `0x6483e08`).
- **Target**: `artifacts/node/115/hl-node`, 105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates**: ELF64 virtual addresses; FDE extents from `make fde-index` (`work/index/node-115-fde.tsv`).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie`. `ext.rs` is an `rlib` built with `-C codegen-units=1`; `main.rs` is a `bin` built with `-C lto=off -C codegen-units=16 -C save-temps`, and the function is read from the `*.rcgu.o` objects. No crates.io dependencies, no byte transplantation.

## Bounded question

Can independently written Rust reproduce the unmatched closure-denominator FDE `0x294b8d0..0x294ba67` (407 B) listed in `RE-007-node115-dex-registry-closure`?

## Result

| Window | Bytes | Raw-equal | Relocation bytes | Non-relocation diffs |
| --- | ---: | ---: | ---: | ---: |
| `0x294b8d0..0x294ba67` | 407 | 367 | 40 (10 slots) | 0 |

Relocation-qualified: the compiled `<Map<slice::Iter<Perp>, F> as Iterator>::fold` monomorph from `main.rs` has the same length and equal bytes outside the 10 relocation slots. Masked slots: GOT memcpy `0x64df508`, two direct calls to drop glue `0x42320d0`, GOT callee `0x64e6c68`, the message string `0x7c95fa`, the Debug vtable `0x6484140`, the `Location` `0x6483e08`, GOT `unwrap_failed` `0x64df6a0`, GOT `0x64df4c0` and `_Unwind_Resume@plt`. Masked bytes are not proven equal; `offline.log` lists each target address.

## Observations (binary)

1. Two call sites, `0x2a49140` and `0x2a491b1`, both in one caller. The caller builds the iterator `{begin, end, s}` from `s = [r14+0xb00]`, where `s+0x1338`/`s+0x1340` is a Vec of `0x510`-byte elements, and allocates `n*0x110` bytes for the output.
2. Per element `p`: when `p+0x378 == i64::MIN` the 0x110-byte output slot gets tag `0x8000000000000000` at offset 0 (a niche `None`).
3. Otherwise `i = p+0x50` is checked against `s+0x4640` (Vec of `0x200`-byte elements at `s+0x4638`). Out of range stores error tag `0x156` and calls the `Result::unwrap` failure path (message length `0x2b`). In range builds the same `0x156` error and drops it through `0x42320d0` (eager `ok_or`). Then `p+0x4a0` (read before the drop), `p` and `&s.v[i]+0x18` go to GOT callee `0x64e6c68`, whose 0x110-byte result is copied into the Vec.
4. The `SetLenOnDrop` length is written back on return and on unwind.

## Inferences (codegen-constrained, not proven source text)

- Source shape (field names invented): `s.perps.iter().map(move |p| if p.f378 == i64::MIN { None } else { ext::mk(p.f4a0, p, &s.v.get(p.pdi).ok_or(L1Error::UnknownPdi).unwrap().inner) }).collect::<Vec<Option<_>>>()`.
- `p.f4a0` is evaluated as the first call argument before the lookup. Binding the lookup to a `let` first moves the `p+0x4a0` load after the drop and shrinks the frame to `0x138` (394 B, not matching).
- The out-of-line fold matches a multi-CGU, non-LTO build. With `codegen-units=1` the fold is inlined into `from_iter`.

## Negative results (kept, see `offline.log`)

| Variant | Size | Outcome |
| --- | ---: | --- |
| `codegen-units=1` | n/a | fold inlined, no 407 B symbol |
| `let e = ...unwrap(); mk(p.f4a0, p, &e.inner)` with CGU=16 | 394-395 B | `f4a0` loaded after the drop, smaller frame |
| `-C lto=thin`, CGU=16 | 406 B | callee becomes a direct call instead of the GOT call |

## Unknowns

- What GOT callee `0x64e6c68` and drop glue `0x42320d0` are; neither is matched here.
- The real types behind the `0x510`, `0x200` and `0x110` strides and the `0x378` niche field.
- The enclosing caller around `0x2a49140` is not matched.

## Verification

```sh
make fde-index
python3 research/work-items/RE-007-node115-dex-registry-perp-fold/rebuild.py --self-test
python3 -m unittest tests.test_dex_registry_perp_fold_115 -v
cd research/work-items/RE-007-node115-dex-registry-perp-fold && sha256sum -c MANIFEST.sha256
```

Six corruption controls (binary digest, FDE bound, overlap, two non-relocation bit flips, shifted relocation mask) must all be rejected.

## Gate status

Partial identity evidence only: 1 FDE / 407 B newly registered for dex-registry. The `identity` gate stays `false`.
