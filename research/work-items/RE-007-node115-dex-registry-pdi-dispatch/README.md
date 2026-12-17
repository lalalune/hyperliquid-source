# RE-007 · Node #115 dex-registry pdi -> clearinghouse dispatch (`0x2a88a20`, 202 B)

- **Issue / component**: #3920, `dex-registry` (`l1/src/dex_registry/clearinghouses.rs`).
- **Target**: `artifacts/node/115/hl-node`, 105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates**: ELF64 virtual addresses; FDE extents from `make fde-index` (`work/index/node-115-fde.tsv`).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=1`; `ext.rs` (placeholder) compiled as an `rlib`, `main.rs` as `--crate-type=bin --emit=obj`. `\x23![forbid(unsafe_code)]`, no crates.io dependencies, no byte transplantation.

## Bounded question

Can independently written Rust reproduce the unmatched closure-denominator FDE `0x2a88a20..0x2a88aea` (202 B), listed in `RE-007-node115-dex-registry-closure` against `Location` `l1/src/dex_registry/clearinghouses.rs:11:29`?

## Result

| Window | Bytes | Raw-equal | Relocation bytes | Non-relocation diffs |
| --- | ---: | ---: | ---: | ---: |
| `0x2a88a20..0x2a88aea` | 202 | 166 | 36 (9 slots) | 0 |

Relocation-qualified from one source function (`dexreg_pdi_dispatch`). Masked slots are the three direct call targets, the tail-jump target, the two GOT calls, the message string and the two constants passed to `unwrap_failed`. Masked bytes are not proven equal.

## Observations (binary)

1. `pdi == 0` (`rdx`) returns `0` without touching `self`.
2. `pdi >= self+0x1340` (Vec len) takes the cold path: L1 error discriminant `0x156` (16-bit store into a `0x70`-byte stack slot), then GOT `0x64df6a0` (resolves to `0x1680c30`) with `esi = 0x2b` (43, the length of the `Result::unwrap()` on an `Err` message), `rdx = &err`, `rcx` = Debug vtable, `r8` = `Location(l1/src/dex_registry/clearinghouses.rs:11:29)`. Its landing pad drops the error through `0x1a57df0` and resumes via `0x3968030`; GOT `0x64df4c0` (resolves to `0x1680cab`) is the cannot-unwind terminator.
3. On the hot path the same `0x156` error is built and dropped through `0x1a57df0` (the eager `ok_or` argument), then `x = ch[pdi]+0x58` (stride `0x510`, base `self+0x1338`).
4. Tail jump to `0x2a88650(self, rsi, rdx, rcx, r8 = pdi)`: `(rdx, rcx) = (x, 0)` when `x != 0`, else `(0, 1)`. The two paths keep separate `rdi`/`rsi` moves and merge only at the epilogue.

## Inferences (codegen-constrained, not proven source text)

- `self.clearinghouses.get(pdi).ok_or(L1Error::UnknownPdi).unwrap()`, with a non-trivial `Drop` on the error, explains the eager construct-and-drop on the hot path and the `unwrap_failed` cold path.
- The callee receives one 16-byte scalar pair of two 64-bit words, value first. A `(u64, u64)` struct built in two branches reproduces the unmerged per-path moves. The source type of that pair is unknown.

## Negative results (kept)

| Variant | Size | Outcome |
| --- | ---: | --- |
| `enum { A(u64), B }` argument | 202 B | Tag first: `rdx`/`rcx` swapped |
| Two separate calls, `(u64, bool)` | 196 B | `rdi`/`rsi` moves hoisted above the branch |
| `(u64, bool)`, `(u64, K)`, `(u64, Option<()>)` pairs, `NonZeroU64` match | 191 B | Folded to `sete` |
| Niche `enum { A(u64, bool), B }` | 196 B | Not matching |

## Unknowns

- Names and semantics of `0x2a88650` and of clearinghouse field `+0x58`. The callee compares `x` with `chs[0]+0x58` even when the flag is set.
- The source type of the `(x, flag)` pair.
- The `L1Error` drop glue `0x1a57df0` is not matched here.

## Verification

```sh
make fde-index
python3 research/work-items/RE-007-node115-dex-registry-pdi-dispatch/rebuild.py --self-test
python3 -m unittest tests.test_dex_registry_pdi_dispatch_115 -v
cd research/work-items/RE-007-node115-dex-registry-pdi-dispatch && sha256sum -c MANIFEST.sha256
```

Six corruption controls (binary digest, FDE bound, overlap, two non-relocation bit flips, shifted relocation mask) must all be rejected.

## Gate status

Partial identity evidence only: 1 FDE / 202 B added to the dex-registry registered windows. The `identity` gate stays `false`. Most of the 393-FDE closure denominator is still unmatched, and callee, data, vtable, relocation-target and unwind closure are not established here.

## Next step

Callee `0x2a88650`, then the next small unmatched closure FDEs (`0x434fae0`, 329 B; `0x294b8d0`, 407 B).
