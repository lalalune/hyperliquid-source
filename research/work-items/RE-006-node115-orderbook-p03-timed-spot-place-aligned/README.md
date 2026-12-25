# RE-006 node #115: timed spot order placement 0x55f8b70, 0x55f9290, 0x2c6b3b0 (equal extent, partial)

Task: exchange issue #3919, priority 1. The goal was to clear the extent mismatches of these three windows.
Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Status: **partial, equal extent**. Each copy is 1,813 B, the same length as its #115 FDE body. All 33
relocation fields per copy are PC-relative (PLT32/PC32/GOTPCREL(X)) and are masked. Of the remaining bytes,
60 differ in each copy, all inside +0x119..+0x15a. The windows are registered as `offset-aligned` and are
not raw-equal or relocation-qualified. This packet replaces the 1,799 B build in
`RE-006-node115-orderbook-p03-timed-spot-place-55f8b70/`, which stays in the tree as the earlier
negative result.

| Start | Bytes | Copy | Build | Non-relocation differences |
|---|---:|---|---|---:|
| 0x55f8b70 | 1,813 | ExL (exchange fields from +0x16d0) | `--cfg exl` (`NPAD = 366`) | 60 |
| 0x55f9290 | 1,813 | ExM (fields from +0xb60) | default (`NPAD = 0`) | 60 |
| 0x2c6b3b0 | 1,813 | ExM layout, central copy | default (`NPAD = 0`) | 60 |

## What changed relative to the 1,799 B build (source facts)

The semantics are the same as in the earlier packet's README: the `one_in(50)` sampled `Instant` wrapper,
the saturating placement count, the listed-asset test, `place`, and the observer accepted/refused slots.
What closed the 14 B gap and the register permutation:

- **Stand-in fidelity.** `one_in` is an external `extern "C-unwind"` declaration, so the call goes through the
  GOT and can unwind, as in #115. The placement callee is a real `#[inline(never)]` function with a panic path.
- **Order source.** The origin is `Origin::Trade { t, rows, extra, u }`, and `trade` takes `rows`/`extra` by
  value and `t`/`u`/`user` by reference. The order and origin are rebound
  (`let (o, g) = (order, origin);`) right before the placement call, which keeps separate stack slots.
- **Callee shapes.** `best()` returns `[Option<NonZeroU64>; 2]` and the midpoint uses `NonZeroU64::midpoint`.
  The notional is `overflowing_mul` with the `> i64::MAX - 1` limit (`mul`).
- **Build.** A thin-LTO bin with `-Cllvm-args=-import-instr-limit=30`, a flag used by other packets in this
  repository. The jemalloc-shaped allocator shim is copied from the earlier packet.
- **ExL layout.** Every exchange field after `meta` is 0xb70 bytes (366 words) further in ExL. This is
  checked by the byte-equal displacements in the 0x55f8b70 copy.

## Remaining difference (observation, then inference)

The same thing happens in all three copies (see `offline.log`). #115 copies the 56-byte `extra` value tail
first: `mov rax,[rcx+0x30]` / `mov [rsp+0x118],rax`, then three 16-byte moves, then the store of `t` to
`[rsp+0x128]`. The rebuild does the three 16-byte moves first, then the 8-byte tail, then the `t` store. The
instructions are the same; only the order differs, which shifts 60 bytes.

Inference, not established: this is the SelectionDAG order of the `extra` memcpy against the `t` store, and it
depends on IR order or lifetime markers in the caller. None of these source variants changed it: four `Extra`
layouts or field splits, `repr(C)` on and off, all 24 field orders of the `Origin::Trade` literal, and three
pre-bindings. They were run in scratch and are not evidence.

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-timed-spot-place-aligned/record.py --out work/aligned

Without `--write`, the script checks that `bodies.bin` and `records.json` are reproduced byte for byte. It
calls `byte_progress.compare` on each window. There is no Cargo graph and no registry dependency:
plain `rustc` with no `--extern`. Two clean-environment runs (`env -i`, empty `CARGO_HOME`) gave the same
digests (`offline.log`). Test: `tests/test_orderbook_p03_timed_spot_aligned_115.py`. It includes a single-bit
corruption control on the target and on the source bytes.

`timed.rs` uses `unsafe` only for the FFI stand-in declarations, the allocator shim and one `u64 ->
NonZeroU64` transmute that matches the target's unchecked load. Nothing built here is run.
