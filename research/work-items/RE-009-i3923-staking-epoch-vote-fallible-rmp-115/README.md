# EpochVote fallible MessagePack writer, third crate copy (0x36908d0)

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Issue: 3923 (abci part list abci-p02); component `staking`, as the registered twins.
- Question: 0x36908d0 (679 B) has the shape of the registered fallible EpochVote writer 0x518bd50 (687 B) but is 8 bytes shorter. Why?

## Observations

- 0x36908d0 sits next to the third crate copies of the EpochVote owned and pretty-JSON writers (0x3690580, 0x3690b80; registered as bulk copies). Its only caller is 0x417ed50.
- It differs from 0x518bd50 at the `eti` field: 0x518bd50 calls a helper with the key folded in and passes the time by double reference; 0x36908d0 calls 0x41a0380 with the key `Time` and its length 4 as arguments.
- `build.sh` is the RE-001-node115-action-tracker-writers recipe (without `-j4`). `replies.rs` is that packet source plus two lines: `to_vec_named::<EpochVote<Time>>` is kept, and a second user of `timed` (`Stamp`) passes its key at run time. The build gives a 679-byte body equal to 0x36908d0 outside relocation fields, 622 of 679 bytes raw-equal (offline.log).
- Variants (variant.py): with a literal key in the second caller, or without it, the fallible writer is 667 bytes and matches none. So in this crate `timed` has callers with different keys, and its key is not constant-folded.

## Not established

- `Stamp` is a build device: it stands for some other user of the same helper in that crate with a different key. Which type that is, is open.
- 9 of 12 calls reach callees that this build does not compile equal, among them the `timed` instance 0x41a0380 (172 B; ours 189 B). Only the caller window is claimed.
- Operands are compared by destination. No linked image was built, and no acceptance gate changes.

## Reproduce

```sh
python3 research/work-items/RE-009-i3923-staking-epoch-vote-fallible-rmp-115/verify.py --rebuild --self-test
python3 research/work-items/RE-009-i3923-staking-epoch-vote-fallible-rmp-115/variant.py
python3 tools/run_tests.py --only test_staking_epoch_vote_fallible_rmp_115.py
```
