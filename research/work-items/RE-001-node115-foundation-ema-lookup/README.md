# RE-001 node #115: moving-average row lookup

Issue #3906. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** The probe emits a 568-byte function equal to the complete FDE `0x5a327a0..0x5a329d8` in every byte outside
five relocation fields. Two separate builds give the same body. The body is relocation-qualified: its operands are
resolved, not placed. Neither side has an exception table.

## What the body does

It looks up a 20-byte key in an `L1Map` with 104-byte values, reads the tracker at +16 and returns the key with a
number, or nothing for an absent key:

1. `L1Map::get`: the small form calls the binary search at `0x57f8090`, the tree form compares keys with `memcmp`.
2. `EmaTracker::value`: zero for a zero denominator, then `assert!(self.denom > 0.)`, then numerator over denominator.
3. A finite quotient that is zero or greater is kept. Any other quotient becomes zero.

The [latency projection packet](../RE-008-node115-latency-ema-projection/README.md) described this behaviour from the
disassembly. The [tracker packet](../RE-001-node115-foundation-ema/README.md) has the update side and the crate code in
`src/node115-base/src/guards/ema.rs`. Neither compiled this body, and no crate change follows from it.

## What the match depends on

- `L1Map::get` and `EmaTracker::value` sit in a separate crate and carry no `#[inline]`. The final filter does.
- `get` has a second user. With a single caller the optimizer folds it earlier and the registers change.

These are conditions of this probe. They fit the node but do not prove its attributes or crate borders.

## Operands

| Offset | Node operand | Check |
| ---: | --- | --- |
| 71 | slot `0x64dfb50` | dynamic symbol `memcmp` |
| 242 | `0x57f8090` | binary search from the [rows packet](../RE-001-node115-alt-l1map-rows/README.md) |
| 546 | `0x466dc4` | text `assertion failed: self.denom > 0.` |
| 553 | `0x63fdc38` | location `base/src/ema_tracker.rs:58:13` |
| 564 | slot `0x64df730` to `0x1680e60` | one fixed function, named `core::panicking::panic` by the source |

## Unknowns

The names of the function, the row and the filter are unknown. Row fields outside the tracker are layout stand-ins.
The caller at `0x5b80ea0` and the update at `0x5a72580` are not matched. This packet closes no gate.

## Reproduction

```sh
python3 -B research/work-items/RE-001-node115-foundation-ema-lookup/rebuild.py --build /tmp/ema-lookup
python3 -B research/work-items/RE-001-node115-foundation-ema-lookup/rebuild.py
python3 -B -m unittest tests.test_node115_foundation_ema_lookup
```

The first command compiles with Rust 1.95.0 and fails if the stored body changes. Nothing is executed.
