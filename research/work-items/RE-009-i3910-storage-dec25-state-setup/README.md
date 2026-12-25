# RE-009 #3910 / #3927: the exchange state gets its 0xb70-byte setup (1 FDE, 2,701 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x548ce30` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`.
- Tag: `abci`, no dependency. Basis: `RE-001-node115-fde-residual-ledger-s3` lists it as `first-party:abci`, and its only direct caller,
  `0x5a6bfb0`, has Locations in `node/src/node.rs`. `RE-001-node115-ownership-rules` gives no owner of its own (`R7`, weak). The function
  has no string or Location that names its crate.

## Observed

Arguments: a box of 0x42c8 bytes and a value of 0xb70 bytes. Result: a box of 0x4e38 bytes.

1. Every field moves from the old box to a new value. Bytes `0x0..0x7c0` keep their offset, the 0xb70-byte value goes to `+0x7c0`, and the
   rest moves up by 0xb70. This confirms the insertion that `RE-008-abci-box-layouts-115` derived from the sizes.
2. Bytes `0x0..0xb9b` of the old box are one part (0x1700 bytes and three small fields in the new layout). It is built in a stack slot of its
   own and then copied into the new value.
3. The new value is boxed and the old box is freed. If the allocation fails, the new value is dropped with `0x563e6b0` and the old box
   is freed.

## What the bytes required

| Source form | Effect |
| --- | --- |
| Field boundaries, for example `0x37f0` (0x40 bytes), `0x3830` (0x28), `0x3ce8` (0x58), `0x3d40` (0x38), `0x40c0` (0x78), `0x0` (0x80) | each boundary changes the order of the loads and stores of one region. For these regions the splits were enumerated with `llc`. Merging `0x40c0` and `0x4120` or leaving them split gives the same code, so that boundary is open |
| Structs with the compiler's own field order, declared in the order of the copies | small fields are stored in the declaration order, which is not the order of the offsets |
| `0x42ac` as two 16-bit fields | one 32-bit move next to its store. As one `u32` it is loaded early and kept in a register |
| The first part is one flat struct, filled by a method by value that LLVM inlines and rustc does not | its stack slot becomes live only after the copy of `0xba0`. With a nested struct, or with rustc's own inlining, two moves trade places |
| Drop code of the new value may unwind | the landing pad that ends in `panic_in_cleanup` |

## Inferred, not established

- All names, and that the old box is an exchange state (from earlier work on its drop code). Fields are named after their offset.
- What the fields hold. The stand-ins have the sizes, offsets and copy behaviour that this function shows. `K1` to `K38` only make the
  compiler choose the offsets of #115; the real types do that in some other way.
- `#[cold]` stands for whatever kept the step out of rustc's inliner in the original. It is not evidence for that attribute.
- Callees are stand-ins and not compared here. `verify.py` checks the addresses of the known callees.

## Checks

`offline.log` is the output of `python3 verify.py --rebuild --self-test`: two offline builds, each with an empty `CARGO_HOME`, then the
comparison, then one-bit and structural corruptions, which must all be rejected. The test is
`tests/test_storage_i3910_dec25_state_setup_115.py`. The source is MIT and independently written.
