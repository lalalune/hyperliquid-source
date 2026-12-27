# RE-008 #3928 · A staking user confirms a link

Component `staking`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source and build shape gives `0x469fe90`, a method of `StakingLinkTracker` that had no
comparison window? The owner is decided in the
[staking inventory](../RE-001-node115-staking-binary-inventory/).

| FDE | Bytes | Raw-equal | Relocation bytes | Differences outside fields |
|---|---:|---:|---:|---:|
| `0x469fe90..0x46a02ea` | 1,114 | 1,050 | 64 | 0 of 1,050 |

The unwind record is equal. The function has no exception table, in the node and here.

## Findings

- The receiver starts with an `L1Map` from a user to a 0x15-byte enum. The argument holds the staking user at
  0 and the trading user at 0x14. The result has the tag in two bytes: 0x1a2 without an error.
- Tag 0 holds the staking user that a trading user asked for, tag 1 the staking user of a trading user, tag 2
  the trading user of a staking user.
- The step fails with status 0x16f and a text unless the trading user asked for this staking user
  ("Trading user must request before staking user") and if the staking user has a link with tag 1 or 2
  ("Staking user already has a link established"). Its own request (tag 0) is no obstacle and is overwritten.
- Then it writes tag 1 for the trading user and tag 2 for the staking user.
- The first check is a function of its own that takes the wanted staking user by reference. With the comparison
  in the body itself, 18 bytes differ: the address is copied to `rsp+0x11` instead of `rsp+0x10`, and two
  copies change places.

## Harness

`tracker.rs` is new, `l1_map.rs` is the file of the
[insert family](../RE-001-node115-alt-l1map-insert/) and `jemalloc.rs` declares the allocator that the node
uses. The crate has 16 codegen units; the program is linked with ThinLTO. No other options.

## Operands

| Operand | Destination | Result |
|---|---|---|
| two searches of the small form | `0x4559130` | our callee has the same 571 bytes outside its fields |
| two inserts | `0x3ce1080` | our callee has the same 1,325 bytes outside its fields |
| two texts | `0x7db46e`, `0x7db418` | all 45 and 43 bytes equal |
| `memcmp` | GOT `0x64dfb50` | import |
| `_rjem_malloc` | GOT `0x64df480` to `0x6355830` | the registry has this function as `_rjem_malloc` |
| `raw_vec::handle_error` | GOT `0x64df498` to `0x141e264` | the registry has this function as `handle_error` |

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log), rustc 1.95.0 with target x86_64-unknown-linux-gnu. The behaviour
  tests cover both errors, all three tags on both sides, and both forms of the map.
- Proof of change: [census.json](census.json) has every operand with its target. Before: no window.
  After: equal length and no difference outside relocation fields. Each single-bit change outside the
  fields is rejected.
- Runtime logs: [offline.log](offline.log). Static comparison and reconstructed Rust only. The node was not run.

```sh
python3 -B research/work-items/RE-001-node115-staking-link-confirm/verify.py
python3 -B tools/run_tests.py --only tests/test_staking_link_confirm_115.py
```

The verifier builds twice, runs the tests, compares, and requires `bodies.bin` and `census.json` to be
reproduced.

## Limits

- The two texts were read from the node. Names are descriptive, except where they come from its texts.
- `Status` has only its size, the tag 0x16f and a `String` payload; the other variants are stand-ins.
- Equal code does not prove the original source text. 14 forms of the source gave the same bytes.
- The fields are not filled in the stored body. No gate changes.
