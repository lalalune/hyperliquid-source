# RE-006 node #115: timed perp order placement 0x55f7e00 (equal extent, v3)

Task: exchange issue #3919, priority 1 (extent mismatch `node115-fp-orderbook-p03-timed-perp-place-55f7e00`).
Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Status: **equal extent, not raw-equal**. The rebuild is 1,834 B with the target's frame (`sub rsp, 0x268`).
337 of 342 instructions are equal in place. 116 non-relocation bytes differ, all at `+0x10f..+0x27b`, from two
scheduled load/store pairs. The window is no longer an extent mismatch. This packet replaces the 1,825 B build
in `RE-006-node115-orderbook-p03-timed-perp-place-55f7e00-v2/`. That packet, and the v1 packet before it, stay
in the tree as earlier negative results.

| | #115 | v2 build | this build |
|---|---:|---:|---:|
| length | 1,834 | 1,825 | 1,834 |
| frame | 0x268 | 0x248 | 0x268 |
| equal in place, operands exact | | 260 | 337 |
| slot-masked multiset differences | | `sub/add rsp` | none |

## Observations (#115 disassembly)

- Frame slots in the target: `Placed` 0x40, asset 0xf0, kind 0xf8, `Req` 0x110, origin 0x1d0, `us` 0x230,
  by-value user argument copy 0x250. The end `Instant` from `Instant::now()` in the timing tail is stored at
  0xf8/0x100, in the same slot as kind. The `duration_since` result uses the `Req` slot (0x110), and the start
  `Instant` uses the origin slot (0x1d0).
- Kind is stored as one qword (`mov qword ptr [rsp + 0xf8], 2`). The next object, `Req`, begins 0x18 bytes
  above it, at 0x110.
- Nothing in the function touches `rsp+0x08..+0x1e`. The lowest locals are a byte at 0x1f, a qword at 0x20 and a
  dword at 0x2c. The only outgoing stack store is `mov qword ptr [rsp], rbp` (the `&Req` argument of
  `place_perp`). With the 24-byte kind alone (control below), every slot sat exactly 0x10 below its target
  offset, so the remaining gap is a 16-byte extension of the bottom of the frame.
- `place_perp` (0x5591630, FDE 1,712 B, frame 0x1b8 with six pushes) reads only its first stack argument
  (`[rsp + 0x1f0]`, five loads). Its other caller, 0x555f0d0, stores only `[rsp]` before the call.

## Inference (supported by the controls below, not by a symbol)

1. **Kind is a 24-byte object of which only the tag is written.** Placeholder: `#[repr(u64)] enum Kind
   { A(u64,u64), B(u64,u64), C }` with `Kind::C`. LLVM stack colouring visits slots largest first. With an 8-byte
   kind, the 16-byte end `Instant` merged into the 20-byte user argument copy. That raised the copy's use density,
   so the copy sank down the frame. With a 24-byte kind the end `Instant` merges into kind (as at 0xf8 in
   #115). The argument copy is then left alone and sorts to the top of the frame (0x250).
2. **`place_perp` takes more stack-passed arguments than it reads.** One extra 8-byte parameter, unused by the
   stand-in, raises the call frame reservation from 8 to 16 bytes. ThinLTO dead-argument elimination keeps the
   signature, because the function is address-taken, and passes poison, so no store is emitted. That accounts for
   the 16 untouched bytes at the bottom of the frame. One `u64` and one `(u64,u64)` give byte-identical bodies.
   Three stack slots overshoot (frame 0x278). The type, name and count of the dead parameter(s) are not
   recoverable from this function: either one or two dead 8-byte slots fit.

## Controls (offline.log)

| source change from v2 | length | frame | equal in place |
|---|---:|---:|---:|
| none (v2) | 1,825 | 0x248 | 260 |
| 24-byte `Kind` only | 1,825 | 0x258 | 212 |
| dead parameter only | 1,834 | 0x258 | 231 |
| both (this packet) | 1,834 | 0x268 | 337 |
| both, three dead stack slots | 1,843 | 0x278 | 214 |

Passing `(7,9)` instead of `(0,0)` as the dead `(u64,u64)` argument gives a byte-identical `vv_` body. This
confirms that the call site receives poison.

## Remaining difference

- `mov rax, [rcx+0x30]; mov [rsp+0x218], rax` (the last `Origin::Trade` row word) is scheduled after the
  `extra` copy in the rebuild and before it in #115. This is the same 60 B residual as in the timed spot copies
  (RE-006-node115-orderbook-p03-timed-spot-place-aligned), and it is not resolved here.
- `lea rax, [rsp+0xf0]; mov [rsp+0x1b8], rax` (the `Req.ak` pointer) is stored before the `order` copy in #115
  and after it in the rebuild. `Req` literal order, a non-`repr(C)` declaration order and a pre-bound `order`
  copy did not change it. Moving the `us` copy after asset/kind made it worse (328/342).

## Reproduce

    python3 research/work-items/RE-006-node115-orderbook-p03-timed-perp-place-55f7e00-v3/record.py --out work/perpv3

Without `--write`, the script checks that `bodies.bin` and `records.json` are reproduced byte for byte. It uses
plain `rustc` 1.95.0 with no `--extern`, no Cargo graph and no registry dependency. Two clean-environment runs
(`env -i`, empty `CARGO_HOME`) gave the same digests (`offline.log`). Test:
`tests/test_orderbook_p03_timed_perp_place_v3_115.py`. It includes single-bit corruption controls on the target
and source bytes.

`timed.rs` uses `unsafe` only for the FFI stand-in declarations, the allocator shim and one `u64 -> NonZeroU64`
transmute that matches the target's unchecked load. Nothing built here is run.
