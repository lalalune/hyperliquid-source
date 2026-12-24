# RE-006 node #115: timed perp order placement 0x55f7e00 (partial, unequal extent, v2)

Task: exchange issue #3919, priority 1 (extent mismatch `node115-fp-orderbook-p03-timed-perp-place-55f7e00`).
Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Status: **partial, unequal extent (1,825 B vs 1,834 B)**. The window stays `extent-mismatch`. This packet replaces
the 1,736 B build in `RE-006-node115-orderbook-p03-timed-perp-place-55f7e00/`. That packet stays in the tree as
the earlier negative result.

| | #115 | v1 build (1,736 B) | this build (1,825 B) |
|---|---:|---:|---:|
| instructions | 342 | 328 | 342 |
| equal in place, operands exact | | 158 | 260 |
| equal in place, registers masked | | 195 | 260 |
| frame | 0x268 | 0x248 | 0x248 |

The instruction multisets are identical once call/jump/rip targets and `rsp`/`rbx` displacements are masked,
except for `sub/add rsp` (`compiled.json`, `slot_offsets_masked_multiset`). Every register, branch and call
matches. What remains is the stack-slot layout, and disp8/disp32 encodings of the shifted slots make up the 9 B
length difference.

## Observations (#115 disassembly) that the v1 build did not model

- `place_perp` (0x5591630) writes `[ret] = 1`, `[ret+8] = 0` and the `Result` tag at `[ret+0x10]`. The return
  value is a 16-byte header followed by the 0x70-byte `Result` (`Placed` here). The caller copies `ret+0x10..+0x80`.
- `Req.ak` points to an 8-byte asset slot (`rsp+0xf0`). The `&kind` argument (r9) points to a separate 8-byte slot
  (`rsp+0xf8`, value 2) that is reused later for the end `Instant`. These are two locals, not one 16-byte pair.
- The argument order is sret, exchange, &user copy, `false` (ecx), dex index (r8), &kind (r9), &Req on the stack.
- Store order before the call: `src` move into `Req`, `us` copy, asset/kind stores, `&ak`, `order` copied straight
  from the closure environment, `&us`, and the by-value user copy last.
- The notional limit is `cmp r, 0x7ffffffffffffffe; ja`, which is the `o | (r > MAX)` form (`mul3`).
- The midpoint is computed without branching, as in the spot copy (`Some(a?.midpoint(b?))`).

## Source facts that moved the build (each checked in scratch; not evidence by itself)

- The spot packet's environment (extern `C-unwind` `one_in`, `vv_` wrapper, `Origin::Trade`, `-import-instr-limit=30`).
- `place_perp` is address-taken (`black_box` of its fn pointer). Without this, ThinLTO dead-argument elimination
  drops the constant `false` and shifts every argument register.
- `Req` is built in an inlined helper `pplace(ex, &order, user, origin, di)` after the `NoDex` unwrap in the
  closure. This gives the #115 store order. No declaration or literal order of the `Req` fields that keeps the layout changes the output.

## Remaining difference (observation, then inference)

#115 frame slots: `Placed` 0x40, asset 0xf0, kind 0xf8, `Req` 0x110, origin 0x1d0, `us` 0x230, by-value user
argument copy 0x250. The build puts the user argument copy at 0x30, shared with the observer's user copies,
and `Placed` at 0x50. Everything above `Req` is in the same place.

Inference, not established: in #115 the user argument copy has no lifetime markers, or a lifetime that overlaps
the observer calls. That keeps it out of LLVM stack colouring and puts it at the top of the frame. Without that
merge, the observer copies fold into `Placed` and the end `Instant` folds into the kind slot, which together give
the 0x20 extra frame bytes. More than 100 scratch variants did not reproduce this: copy chains, tuple bindings,
`clone()`, by-value helper parameters, late `Result` bindings, and observer argument spellings. A helper that
covers the observer section reaches the 0x268 frame but changes the rest of the body (1,871 B), so it is rejected.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-timed-perp-place-55f7e00-v2/record.py --out work/perpv2

Without `--write`, the script checks that `bodies.bin` and `compiled.json` are reproduced byte for byte. It uses
plain `rustc` with no `--extern`, no Cargo graph and no registry dependency. Two clean-environment runs
(`env -i`, empty `CARGO_HOME`) gave the same digests (`offline.log`). Test:
`tests/test_orderbook_p03_timed_perp_place_v2_115.py`. It includes single-bit corruption controls on the
target and the source bytes.

`timed.rs` uses `unsafe` only for the FFI stand-in declarations, the allocator shim and one `u64 -> NonZeroU64`
transmute that matches the target's unchecked load. Nothing built here is run.
