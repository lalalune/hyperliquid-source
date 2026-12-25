# RE-010 #3912: clones of `SetGlobalAction.pxs`, node #115 `0x3da03c0` and `0x5b49490`

- Component ID: `action-wire`
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes and the pair being an array; inference for names and wrappers
- Scope: two functions, `0x3da03c0..0x3da0655` (661 B) and `0x5b49490..0x5b4973f` (687 B). Virtual addresses.
  No progress gate is requested.

## Result

Both are `<Vec<SetGlobalOracleKindMap> as Clone>::clone`, compiled in two contexts from one type.

| Function | Called by (`SetGlobalAction::clone`) | Size | Equal outside relocations | Relocations | CFI, LSDA |
| --- | --- | ---: | ---: | ---: | --- |
| `0x3da03c0` | `0x3d1e300` | 661 | 613 / 613 | 12 | equal |
| `0x5b49490` | `0x51fece0`, `0x5b55cf0` | 687 | 639 / 639 | 12 | equal |

All 24 destinations are as expected: allocator, `memcpy`, `handle_error`, `_Unwind_Resume` and the drop of the partly
built vector. The drops the builds call (175 B) equal the node's `0x3d8b7d0` and `0x5b18ad0` outside relocations, with
equal CFI and LSDA. They are registered by another packet and not counted here.

## Finding: the pair is an array

The element holds two optional price strings. As `[Option<DecimalString>; 2]` the clones match. As the tuple
`(Option<DecimalString>, Option<DecimalString>)` both contexts give 697 B. The 661 B body comes from the probe of
[RE-001-i3912-payload-clones](../RE-001-i3912-payload-clones/README.md), which already gives the three callers, with
only this type changed; the callers stay equal in either form, so they do not decide it.
[RE-005-oracle-array-21d57a0](../RE-005-oracle-array-21d57a0/README.md) reached the same reading from the other side:
the buffered readers of this type say "an array of length 2".

Wire bytes are the same for both forms. The error text for a pair of the wrong length is not.

## Reproduce

Working directory: repository root. rustc 1.95.0, LLVM 22.1.2, `opt-level = 3`, `overflow-checks`, ThinLTO. All crates
are in this repository. Nothing from the node is executed.

```sh
P=research/work-items/RE-010-i3912-set-global-px-array
python3 -B $P/verify.py --check      # committed bodies against the node
python3 -B $P/verify.py --rebuild    # both contexts built twice, then once with the tuple
```

Output is in `offline.log`. `--check` flips every fixed byte, drops every relocation and shifts the window by one byte
both ways; each control must fail to match, and does.

## Limits

- What in the surrounding crate selects the 661 B or the 687 B form is not isolated; it is not the type.
- A further one-field wrapper around the price gives the same bodies, so wrapper depth is not established here.
- `src/node115-alt-trading-action-deserialize` declares the array since 2026-12-25; the bodies its harness gives stay the
  same ([log](../RE-010-alt-action-deserializers/source-edits-2026-12-25.log)).
- `src/node115-alt-trading-action-serialize` still declares the tuple. Next question: which registered windows of its 14
  layouts change with the array.
