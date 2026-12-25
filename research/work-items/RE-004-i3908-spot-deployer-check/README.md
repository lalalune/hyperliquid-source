# RE-004 #3908: deployer check of spot deploy actions (0x55cee20 and 0x55cf140)

Component `assets`, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Bounded question: can the complete FDEs `0x55cee20..0x55cf132` and `0x55cf140..0x55cf452` be rebuilt from
independent Rust? No gate changes.

## Result

Two first-party FDEs, 2 x 786 B, from one generic function. No difference outside relocation fields (735 and 737 B
raw-equal). All 16 relocation fields of each refer to the expected destination, and the 16 jump-table entries select
the same instructions. This replaces the extent mismatches (790 B) of `RE-004-i3908-p02v-assets-near-miss-extents`;
the window ids stay.

## Observed

- Arguments: a state, a 20-byte user and an action with 16 variants. The result is `Ok` (`0x1a2`) or an error.
- Variants 0, 1 and 4 are always `Ok`.
- Variant 10 needs any token whose optional 20-byte field at `+0x142` is the user. Otherwise the error is `0xee` with
  the text "deployer has not deployed a spot token".
- Variant 5 holds a pair index at `+0x48`. From `i64::MAX / 10` the error is `0x154`, above 9,999 or outside the pair
  vector (state `+0x90`) it is `0x66`, both with the index. The check then uses the pair's first token.
- The other eleven variants hold a token index (at `+0x08`, `+0x20`, `+0x50` or `+0x60`). Outside the token vector
  (state `+0xa8`) the error is `0xfa`.
- The token's field must be empty if `0x36c8430` returns true for the user or if the user is zero. Otherwise it must
  hold the user. If not, the error is `0xef`.
- The two functions differ in one instruction: the first argument of `0x36c8430` is state `+0x4a78` or `+0x3f08`.

## Source shape

- The state has interior mutability (`Cell` here): the node reads the vector lengths again after each call.
- `spot_meta::token`, the zero address and the two pair checks are inlined at link time, not earlier. For `token` that
  keeps a bounds check in the scan that is otherwise removed; this was the open difference of the near miss.
- The token goes through a one-element `vec!`. One of its two allocations calls the shared helper `0x543bf40` with
  size and alignment, which needs another rare caller with a different layout (`other`, a build device).

## Not matched

`0x2c58950` (786 B) is a third copy with state offset `+0x3f08`, not registered here. The rebuild differs from it
only in the order of two cold blocks, `handle_alloc_error` and the scan's panic (17 bytes). About 60 forms of the
scan, the match and the final loop were tried.

## Inferred or unknown

Names are inferences. "Deployer" comes from the error text, and `0x36c8430` is registered by staking as
`is_active_validator`. The meaning of the variants, the kind of interior mutability and all other fields are unknown.
The boundaries are `0x36c8430`, `0x543bf40` and jemalloc.

## Reproduce

From the repository root, with rustc 1.95.0 and Python 3:

```sh
bash research/work-items/RE-004-i3908-spot-deployer-check/replay.sh   # two clean builds and unit tests
python3 research/work-items/RE-004-i3908-spot-deployer-check/census.py --verify
python3 -m unittest tests.test_assets_i3908_spot_deployer_check_115
```

[offline.log](offline.log) is the replay output. The harness has no dependencies and no lockfile. The test flips
one bit outside and inside the relocation fields and in the jump table as negative controls. The captured node was
only read, never executed. MIT.
