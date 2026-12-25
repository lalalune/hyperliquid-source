# RE-008-i3928: byte-identity attempts on the #115 reward distribution 0x422abf0 and validator lifecycle 0x3c3d480 (near misses)

- Component: `staking`; issue #3928. The identity gate stays false. No window is registered.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
  The node is disassembled, never run.
- Claim status: observation for the instruction comparison and the call lists; inference for names, types and the
  source form. Names in the probes are descriptive. The source is independently authored (MIT).
- Scope: two complete FDEs, `0x422abf0..0x422c320` and `0x3c3d480..0x3c3f412`. Callees are stubs or library code and are
  not claimed. Unwind records and LSDA of the builds are not compared.

## Result

rustc 1.95.0, `opt-level=3`, overflow checks, ThinLTO, 16 codegen units, ThinLTO import limit 82. The lifecycle build also sets the
inline threshold to 200; the reward build keeps the default.

| | Reward [reward.rs](reward.rs) | Lifecycle [lifecycle.rs](lifecycle.rs) |
| --- | ---: | ---: |
| Target bytes / instructions | 5,936 / 1,191 | 8,082 / 1,517 |
| Compiled bytes / instructions | 6,060 / 1,220 | 8,585 / 1,620 |
| Equal instructions (branch, call and rip-relative operands removed) | 849 | 674 |
| Same, registers and stack slot numbers blanked | 1,143 | 1,306 |
| Frame, target / compiled | `0x248` / `0x258` | `0x3d8` / `0x398` |
| Calls, target / compiled | 60 / 60 | 73 / 74 |

Neither body matches. The equal counts come from an order-preserving alignment (`difflib`). They are a distance, not credit for a
partial match.

## Observations on the target

- `0x422abf0` holds more than the reward distribution. The due byte is tested first, and the monotonic clock reads, the
  observer map `0x64e0168` and the observer record call `0x1547530` surround the work. This is the shape of the
  `BucketDecision::run` wrapper (`base/src/bucket_guard.rs`) with the staking closure inlined. The closure is a pointer to four words.
- `0x3c3d480` calls `L1Map::get_mut` out of line (`0x3ceaf10`), while the lookups of the profile map are inlined.
  The insert into the change-time map is inlined, the insert into the profile map (`0x3cdd700`) is not.
- Of the callees, `0x3cdd700`, `0x3ceaf10`, `0x3cd7640`, `0x3f166d0`, `0x434f290`, `0x3c37ae0`, `0x3c3a700`, `0x3c35a10`,
  `0x3c36ba0`, `0x4225b80`, `0x3ce5780` and `0x3903310` already have registered windows.

## Source forms that changed the result

About 580 build configurations were compared for the two bodies. Counts are equal instructions with registers and slots blanked.

| Choice | Effect |
| --- | --- |
| Both: the map source of [the matched insert `0x3cdd700`](../RE-001-node115-p06-l1map-insert-family/README.md) with `#[inline]` on `get` | reward 1,130 to 1,143, and the default inline threshold then fits; lifecycle 1,306 |
| Reward: ThinLTO with position-independent rlibs | 60 calls as in the node; one to seven units and fat LTO are further away |
| Reward: stake iterator that yields the address by value | the address keeps its own slot, as at `0x422b7f4` |
| Reward: `get_mut` without `#[inline]` | the ring capacity is loaded once, as at `0x422b87a` |
| Lifecycle: `insert` and `remove` with `#[inline]`, and a profile argument that the compiler sees as read-only | 750 to 1,251 (applied together) |
| Lifecycle: helper that returns `Result<Address, Error>` for the signer | 1,283 to 1,314; gives the second copy of the error at `0x3c3dc0d` |

The lifecycle count of 1,314 is the best one seen. It needs another map source (one module, `#[inline]` on `entry`) and import limit
100. It is not kept here, because the recorded build uses one map source for both bodies.

## Open differences

- Reward: the staged loop places the tree path first, the node the ring path (`0x422ae5f`); the build keeps one more pointer in
  the two borrowed iterators (`0x422b428..0x422b5d0`); the exit test of the seconds is placed after the conversion in the build and before
  it in the node (`0x422be6b`).
- Lifecycle: the node copies the optional new signer of the action to its own slot (`0x2e0(%rsp)`) before the commission check;
  the build reads it from the action. The node keeps `i64::MIN` in `r13` over most of the body; the build loads it again. The tree
  removal of the change-time row is a call in the node (`0x3903310`) and inlined in the build.
- The cause is not known. Swapping match arms, enum variants, wrapper forms and `Option` combinators did not change these places.

## Build devices (not claimed)

- Callees are declared `extern` behind `#[inline(never)]` stubs, and `mod users` holds second callers.
- `Error::AmountRange::pad` and `Error::TooLong::{a, b}` reproduce stored bytes whose meaning is unknown.
- The import limit 82 and the inline threshold 200 are values that came closest, not known settings of the node.
- `env.rs` gives only the layout of the observer.

## Reproduce

```sh
P=research/work-items/RE-008-i3928-reward-lifecycle-identity-attempt
python3 -B $P/verify.py          # rustc and cargo 1.95.0 (offline, locked), llvm-objdump
python3 -B $P/verify.py --static # target side only
python3 -B $P/verify.py -v       # every difference
```

Raw output: [offline.log](offline.log). Numbers and call lists: [records.json](records.json). Test:
`tests/test_staking_i3928_reward_lifecycle_attempt_115.py`.

## The real callees instead of stubs (2026-12-25)

[lifecycle_bodies.rs](lifecycle_bodies.rs) holds the source of the matched callees `0x3c3a700`, `0x3c35a10` and `0x3c36ba0` in the
same crate, takes the addresses for the last two by value as their packets do, and picks the new signer through references.

| | Stubs (`lifecycle.rs`) | Bodies (`lifecycle_bodies.rs`) |
| --- | ---: | ---: |
| Compiled bytes / instructions | 8,585 / 1,620 | 8,470 / 1,593 |
| Equal instructions, exact | 674 | 793 |
| Same, registers and slots blanked | 1,306 | 1,206 |
| Frame (target `0x3d8`) | `0x398` | `0x3d8` |
| Field loads before the commission check (target 14) | 6 | 14 |

This does not settle the function. About 100 lifecycle builds were compared:

- By-value addresses give the frame of the node. With references it is `0x378` to `0x3a8`.
- `*signer.as_ref().unwrap_or(&old_signer)` keeps the optional signer in its own slot, as the node does at `0x3c3d569`. This stops the
  compiler from moving the field loads below the check. The forms that take the value load 6 fields there.
- With the by-value form and the bodies the blanked count is 1,302, so the bodies alone change little.
- The node still differs in two larger places: the tree removal of the change-time row is a call (`0x3903310`), and the
  constant `i64::MIN` stays in `r13`.

**Unit count.** The node was built without a `codegen-units` setting. rustc then merges small units, which an explicit 16 does not.
Without the option the reward probe is the same (1,143), the stub probe is further away (1,123 instead of 1,306), and the probe with
bodies is the same. So leaving it out does not explain the remaining differences.

## Next step

[Another packet](../RE-008-node115-staking-reward-distribution-identity/README.md) has since matched `0x422abf0` at its full extent, so the
reward probe here is only a record of what did not work. `0x3c3d480` still has no match. That packet and the
[jailing one](../RE-008-node115-staking-jailing-identity/README.md) got theirs from what this packet did not try: `L1Map` methods without
`#[inline]`, `VecDeque::binary_search_by` in a codegen unit of its own, and a library crate under a small final crate. Try those
three on `lifecycle_bodies.rs` next.
