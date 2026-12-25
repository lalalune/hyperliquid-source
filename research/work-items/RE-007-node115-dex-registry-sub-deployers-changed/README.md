# RE-007 #3920 · HIP-3 sub-deployer change loop and `L1Map::retain`

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: [step2-b](../RE-007-node115-i3920-step2-b/) rebuilt the caller of the
sub-deployer change loop, but the loop itself (`0x469e2e0`) came out at 2,241
bytes against 2,196, and the map filter it calls (`0x3ce9710`) at 1,076 against
1,381. What source and build shape gives both complete functions?

| FDE | Attribution | Bytes | Raw-equal | Equal outside fields |
|---|---|---:|---:|---:|
| `0x469e2e0..0x469eb74` | dex-registry | 2,196 | 2,065 | 2,064/2,064 |
| `0x3ce9710..0x3ce9c75` | foundation | 1,381 | 1,348 | 1,345/1,345 |

Both exception tables (76 and 28 bytes) are equal too. These two windows
replace the two unequal-extent rows of
[step2-bindings](../RE-007-node115-i3920-step2-bindings/).

## Findings

- The item's fields are read in the order `allow`, `user`, `action`, and the
  deployer is the left operand of the comparison.
- The key for `seen.insert` is built a second time from the item (`0x469e559`).
  Two plain `(action, user)` tuples do not give this: rustc's GVN pass reuses the
  first. `(action, user).clone()` does.
- The old table is cloned through an `Option<&_>`. A direct `clone()` lacks the
  copy at `0x469e352..0x469e3d8`. `unwrap_or_default`, `unwrap`, `expect` and
  `let else` after it all give the same bytes, so which one was used is open.
- The final limit is checked with `map(len).all(|n| n <= 3)`. A `for` loop, or
  `any` with `> 3`, gives other code.
- `L1Map::iter` is `#[inline]` and the `next` of its iterator is not. The shared
  [l1_map.rs](../../../src/node115-base/src/l1_map.rs) has it the other way round.
  `harness/l1_map.rs` differs from it only in these two attributes. The shared
  file is unchanged, because other packets pin its digest.
- The call to `btree_map::Iter::next` at `0x469e973` follows from ThinLTO's
  default import limit of 100 instructions, reduced to 70 for a callee of an
  imported function. `next` has 77 instructions before import if it shares a
  codegen unit with `LazyLeafRange::init_front`, otherwise 54.

## Harness

`harness/update.rs` continues `update.rs` of step2-b; `cases.rs`, `oracle.tsv`,
`keys.rs` and `jem.rs` are the inputs used there. The flags are the defaults for a
release build with ThinLTO, plus overflow checks and five codegen units. The
functions after `retain` are not a reconstruction. They only make rustc merge the
units as described above. The match depends on this: four or six units give other
lengths.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), Linux x86-64, rustc 1.95.0, no Cargo
  dependencies. Three tests pass, including the 38 archived #115 interpreter cases.
- Proof of change: [census.json](census.json) has every operand with its target.
  Before: 2,241/2,196 and 1,076/1,381 bytes, no comparison possible. After: equal
  lengths and no difference outside relocation fields. Each of the 3,409 single-bit
  changes outside the fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust
  only. The node was not run.

```sh
python3 -B research/work-items/RE-007-node115-dex-registry-sub-deployers-changed/verify.py
```

The verifier builds twice, runs the tests, compares both windows and requires
`bodies.bin` and `census.json` to be reproduced.

## Limits

- 19 of the 20 distinct callees are equal to the target outside their own fields.
  `Entry::or_default` (`0x3f195e0`) is 378 bytes here against 377; its own window is
  registered from another packet.
- GOT operands are checked for one slot per symbol, and their targets are recorded.
  The `Location` at `0x646f278` is recorded but not compared.
- Equal code does not prove the original source text. Names are inferred.
- No gate changes. `identity` stays `false`.
