# RE-007 · Node #115 dex-registry pdi -> clearinghouse dispatch (`0x2a88a20`, 202 B)

- **Issue / component**: #3920, `dex-registry` (`l1/src/dex_registry/clearinghouses.rs`).
- **Target**: `artifacts/node/115/hl-node`, 105,896,032 B, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Coordinates**: ELF64 virtual addresses; FDE extents from `make fde-index` (`work/index/node-115-fde.tsv`).
- Rust 1.95.0 via locked offline Cargo, edition 2021, release opt-level 3, overflow checks, PIE and one codegen unit. No dependencies or captured execution. Binding audit based on `fe3cb2e3e6`.

## Bounded question

Can independently written Rust reproduce the unmatched closure-denominator FDE `0x2a88a20..0x2a88aea` (202 B), listed in `RE-007-node115-dex-registry-closure` against `Location` `l1/src/dex_registry/clearinghouses.rs:11:29`?

## Result

| Window | Bytes | Raw-equal | Relocation bytes | Non-relocation diffs |
| --- | ---: | ---: | ---: | ---: |
| `0x2a88a20..0x2a88aea` | 202 | 166 | 36 (9 slots) | 0 |

The registered body and RELA offsets are unchanged. The original standalone
rustc build recorded its own symbol hash in records.json. The new
[offline log](offline.log) identifies the Cargo symbol and two clean
builds. All nine four-byte fields are zero in the object. Each masked
redirect still passes the original comparison and fails verify.py.

The caller at 0x2c65d16 copies 16 bytes and a final four bytes into one
stack slot before passing its address in RSI. This replaces the earlier
one-word argument projection. The projected error variants come from
the #115 PDI sweep probe. Rust now emits drop_in_place for both direct
drops and the same function in the Debug vtable. The path remap on
clearinghouses.rs reproduces the observed panic Location. The previous
notes misidentified both the drop and unwind addresses. The corrected
destinations below are decoded from the signed displacements and checked
against the FDE map and PLT jump slot respectively.

## Observations (binary)

1. `pdi == 0` (`rdx`) returns `0` without touching `self`.
2. `pdi >= self+0x1340` (Vec len) takes the cold path: L1 error discriminant `0x156` (16-bit store into a `0x70`-byte stack slot), then GOT `0x64df6a0` (resolves to `0x1680c30`) with `esi = 0x2b` (43, the length of the `Result::unwrap()` on an `Err` message), `rdx = &err`, `rcx` = Debug vtable, `r8` = `Location(l1/src/dex_registry/clearinghouses.rs:11:29)`. Its landing pad drops the error through `0x44e0810` and resumes via `0x63f0a50`; GOT `0x64df4c0` (resolves to `0x1680cab`) is the cannot-unwind terminator.
3. On the hot path the same `0x156` error is built and dropped through `0x44e0810` (the eager `ok_or` argument), then `x = ch[pdi]+0x58` (stride `0x510`, base `self+0x1338`).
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
- The `L1Error` drop glue `0x44e0810` is not matched here.

## Verification

```sh
make fde-index
python3 research/work-items/RE-007-node115-dex-registry-pdi-dispatch/verify.py
cargo +1.95.0 test --offline --locked --manifest-path research/work-items/RE-007-node115-dex-registry-pdi-dispatch/Cargo.toml
python3 research/work-items/RE-007-node115-dex-registry-pdi-dispatch/rebuild.py --self-test
python3 -m unittest tests.test_dex_registry_pdi_dispatch_115 -v
cd research/work-items/RE-007-node115-dex-registry-pdi-dispatch && sha256sum -c MANIFEST.sha256
```

Six corruption controls (binary digest, FDE bound, overlap, two non-relocation bit flips, shifted relocation mask) must all be rejected.

## Gate status

The audit adds no window. The tail callee, error drop, formatter and
unwind implementation receive no identity credit. The Debug vtable
check covers size, alignment and the two function slots. The actual
error variants and the consumer's full semantics remain unresolved.
The identity gate stays false. The next question is how 0x2a88650
uses the low bit of the flag after the signed subtraction.
