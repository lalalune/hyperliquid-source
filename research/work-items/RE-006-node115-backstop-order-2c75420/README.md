# RE-006 node #115: backstop liquidator order 0x2c75420, 0x560b5f0, 0x560b7f0 (equal extent, partial)

Task: exchange issue #3919, priority 2 (unmatched multi-copy exchange FDEs). Bounded question: can the
borrow-lend backstop order function, whose semantics `RE-010-node115-backstop-order` established, be
rebuilt to the length of its three #115 FDE bodies?
Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Status: **partial, equal extent**. Each copy is 501 B, the same length as its #115 FDE body (no LSDA in any
of the three FDEs). All 11 relocation fields per copy are PC-relative (PLT32/PC32/GOTPCREL(X)) and are masked.
Of the remaining bytes, 87 differ in each copy, all inside +0xe..+0x19c. The windows are registered as
`offset-aligned`; they are not raw-equal or relocation-qualified. Before this packet none of the three FDEs
was covered by any registry window.

| Start | Bytes | Layout (aux state for 0x3c11570) | Non-relocation differences |
|---|---:|---|---:|
| 0x2c75420 | 501 | +0x3ad8 | 87 |
| 0x560b5f0 | 501 | +0x3ad8 | 87 |
| 0x560b7f0 | 501 | +0x4648 | 87 |

The two copies at +0x3ad8 differ in #115 only in the four bytes at +0x17d, the rip-relative displacement of the
`movaps xmm1,[rip+...]` constant load; one built body serves both. In the rebuild that load is 6 bytes earlier
(relocation at +0x177) because of difference 2 below, so the #115 displacement bytes count as unmasked differences.

## Observations (from the target)

- Arguments: `rdi` exchange, `rsi` token, `dl` sell, `rcx` amount (`Option<NonZeroU64>`, zero returns),
  `xmm0` interval (spilled to `[rsp+8]`). Slippage constants `0x458e48` (sell) and `0x459ca8` (buy).
- `0x3695f00` (GOT call) fills a 24-byte result at `[rsp+0x10]`: pair at +0, limit price at +8 (zero returns).
- The bounds table is an `IndexMap<u64, _>` at +0x680 (entries ptr +0x688, len +0x690, hasher keys +0x6b8/+0x6c0)
  with 48-byte buckets, the key at +0x28 and the bounds at +0x10 + 8 * !sell. The inlined `get` has the
  `len == 1` fast path; `IndexMap::hash::<u64>` 0x47172c0 and the core lookup 0x3ed2a10 stay out of line, and
  the bounds check panics through `panic_bounds_check` with location `0x6493b30`.
- Lot cap `0x2d79883d2000 / 0x3c11570(...)` and `umin` with `0x434f580(...)`; a sell with zero size returns.
- The order context (head at +0x670/+0x678, interval, 20 bytes of 0xbb) and the order arguments are built on
  the stack and passed by pointer to the direct call 0x276e8c0.

## Build (source facts)

`main.rs` follows `RE-010-node115-backstop-order` semantics. Stand-ins: `extern "Rust"` declarations for the
three GOT-called helpers (`unsafe` is used only there), and an `#[inline(never)]` local `place_order` for the
direct call. `keep_map_helpers` keeps the IndexMap hash and lookup shared and out of line, as in #115.
Dependencies are the vendored indexmap 2.7.1, hashbrown 0.15.2 (default features; enabling `inline-more`
keeps `IndexMap::get` out of line and gives 378 B) and equivalent 1.0.3. `Cargo.lock` has no registry entries.

## Remaining difference (observation, then inference)

Three things, the same in all three copies:

1. #115 spills the interval (`movsd [rsp+8],xmm0`) after `lea r8,[rdi+0x90]; test bpl,bpl`, in the block after
   the amount test. The rebuild spills it in the entry block.
2. #115 reloads the interval into `xmm2` before the `sell` test that guards the zero-size return. The rebuild
   reloads it into `xmm0` just before the store into the order context.
3. The bound select is `setb cl; xor cl,bpl; cmove` in #115 and `setae cl; xor cl,bpl; cmovne` in the rebuild.

Inference, not established: (1) and (2) are one greedy region split of the interval's live range in #115
(register in the first two blocks and from the tail of the join block on), where the rebuild spills it
everywhere. The rebuild's MIR before and after greedy (`-print-before/after=greedy`) shows the default
37.5 %/62.5 % weights on the amount test; the rustc 1.95 LLVM has no `-debug-only` to show the split decision.
The following source variants were run in scratch and are not evidence. None reached the #115 form:
- 20 spellings of the bound select. `(px < bound) != sell` gives the `setb`/`cmove` polarity, but SimplifyCFG
  folds the None test into a second `cmov` (506 B). `max`/`min` keeps `IndexMap::get` out of line (386 B).
- Interval position in the signature (5 positions).
- `let`-else and `match` forms of the early returns, and `cold_path` on each return.
- A panicking `place_order` stand-in.

## Reproduce

    python3 research/work-items/RE-006-node115-backstop-order-2c75420/record.py --out work/bo-rec

Without `--write` the script checks that `bodies.bin` and `records.json` are reproduced byte for byte and
calls `byte_progress.compare` on each window. Two clean-environment runs (`env -i`, empty `CARGO_HOME`,
`--offline --locked`) gave the same digests (`offline.log`). Test:
`tests/test_exchange_backstop_order_2c75420_115.py`, including a single-bit corruption control on the target
and on the source bytes of each window. Nothing built here is run.
