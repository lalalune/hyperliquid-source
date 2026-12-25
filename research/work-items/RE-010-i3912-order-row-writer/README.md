# RE-010 #3912: order row writer, node #115 `0x3be5030`

- Component ID: `action-wire`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes; inference for names and types
- Scope: one function, `0x3be5030..0x3be5338` (776 B). Virtual addresses. No progress gate is requested.

## Result

| Function | Called by | Size | Equal outside relocations | Relocations | CFI, LSDA |
| --- | --- | ---: | ---: | ---: | --- |
| `0x3be5030` | `0x3d98140` | 776 | 704 / 704 | 18 | equal |

All 18 destinations are as expected: allocator, `grow_one`, `handle_error`, `_Unwind_Resume`, and three functions whose
bodies in this build also equal the node's: `concat` `0x3d9e820`, `do_reserve_and_handle` `0x43bd910` and the drop of
the three parts `0x3d102e0`. Those three are registered by other packets and not counted here.

The row is written big-endian: asset `u32`, price `u64`, size `u64`, one flag byte, the trigger price `u64` for trigger
orders, 16 bytes of cloid when present. Flag byte: `is_buy | reduce_only << 1 | code << 2 | cloid present << 6`.

## What was missing

[RE-009-node115-abci-row-encoder-candidate](../RE-009-node115-abci-row-encoder-candidate/README.md) found the layout, the
types and the codes, and had a body of the same size with 167 bytes different. Two things close the gap:

- The cloid bit is set in its own `if`, after the other flags. Written as `(present as u8) << 6` in the same expression
  the function is 778 B. That explains the `test bpl, 1` that packet left open.
- The price is read before `reduce_only`, the cloid and the asset. Read after the asset, 28 bytes differ.

## Reproduce

Working directory: repository root. rustc 1.95.0, LLVM 22.1.2, `opt-level = 3`, `overflow-checks`, ThinLTO. All crates
are in this repository. Nothing from the node is executed.

```sh
P=research/work-items/RE-010-i3912-order-row-writer
python3 -B $P/verify.py --check      # committed body against the node
python3 -B $P/verify.py --rebuild    # built twice, then three changed sources
(cd $P/probe && cargo +1.95.0 test --offline --locked -p encode)
```

Output is in `offline.log`. `--check` flips every fixed byte, drops every relocation and shifts the window by one byte
both ways; each control must fail to match, and does.

## Limits

- Several spellings give the same body (the cloid test as `bool` or `u8`; `if let`, `map` or `unwrap` for the append),
  so the exact source text is not established.
- Type and field names are inferred. The types come from the RE-009 packet.
- The function is matched alone. Its caller is covered by RE-010-node115-agy-wire-signable-and-votes.

## Registration

`node115-i3912-order-row-writer-3be5030` is the one window on `0x3be5030`. It replaces the unmatched candidate of the
RE-009 packet, which stays as a negative result.
