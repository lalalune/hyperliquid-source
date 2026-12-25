# RE-011 #3917: bridge vote serializers without an edited library

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.

Seven raw-equal bodies of `bridge` came from builds with a changed library: `#[inline(never)]` on `serialize_key` of serde_json 1.0.152 (four,
[withdrawal JSON](../RE-011-i3917-bridge-withdrawal-json/README.md)) or on `serialize_newtype_struct` of rmp-serde 1.3.0 (three,
[vote payment](../RE-008-i3926-vote-payment-5afe850/README.md), [user and usd](../RE-008-i3926-user-usd/README.md)).
**Question:** does #115 need the edits?

| Bodies | Result with the published crates as they are | Build |
|---|---|---|
| 0x2920320 0x2922440 0x44d3d10 0x44d5f70 (JSON, 707 bytes each) | equal outside 18 relocation fields each | `votes`: plain rustc 1.95.0, thin LTO, 16 units, no flag |
| 0x5afce10 0x5afe850 (MessagePack, 335 bytes each) | equal outside 9 fields each | `vectors`: the same and one LLVM option |
| 0x5afe9a0 (MessagePack into an owned vector, 548 bytes) | **not** equal: 563 bytes without, 598 with the option | open, its row stays as it is |

## JSON: what was missing was a second user

`serialize_key` is written with `#[inline]` and is a function of its own in #115: 0x4713ba0 has 970 direct calls from 712 functions, its copy 0x26077c0 has
929 from 686; no call goes through a GOT slot. It calls `format_escaped_str_contents` and has `format_escaped_str` inlined. In a harness that
only writes keys and strings, `format_escaped_str_contents` has one caller, disappears in it, and everything around it is inlined differently.

#115 has another caller: 0x467f8c0 (16 bytes) is `write_str` of the adapter inside `Serializer::collect_str`, which passes each piece to
`format_escaped_str_contents`. So the harness has one record field that is written through `Display` (`Shown` in [types.rs](harness/src/types.rs)). With it the two
JSON votes come out equal, and so do `serialize_key` (520 bytes) and the hex writer (260 bytes) that they call. Without it (`build.sh OUT control`) both have 573 bytes.

Trials with the same sources outside this packet: 5, 7, 8, 9, 10, 12, 14 and 16 units give the four bodies, also with `debug=1` or `panic=abort`; 1, 2, 3, 4, 6 and
11 units, the default setting and `opt-level=2` do not. Without LTO in the final program (only between the units of the crate) one `extend_from_slice`
stays a call: 649 bytes.

## MessagePack: one import decision is still set by hand

`serialize_newtype_struct` for the 20-byte value is 0x52f7bf0 in #115 (219 bytes, 19 direct calls, always with the constant name `Address`). Our compiled function
has the same code. LLVM imports it into the unit of the vote, because its size is 49 and the limit two calls away is 70 (100 x 0.7), and there the name test
folds away: 306 bytes. `-import-instr-evolution-factor=0.45` makes that limit 45; then the call stays and both votes are equal. `-import-instr-limit=60` does the same.
This is not the setting of the node: the third body needs other functions at that distance (`Marker::to_u8`) to be imported. #115 itself has both forms: 0x44d39a0 and 0x44d6240 are
the same two votes with the function inlined. So the cause is local to one part of the image; it is not known. Tried without success: 2 to 16 units, the byte string and the
address in one, two or no separate crates, `#[inline]` on its serializer, one more type around the address, `opt-level=2`, `debug=1`, `panic=abort`.

## Files

- `harness/`: the program. `types.rs` has the votes and trackers, `users.rs` twelve ordinary records, `base` the byte strings through the macro of the published impl-serde.
  Field names and types of the records in `users.rs` are ours. There are no inline marks. `build.sh` builds a mode, `link.sh` stands in for the linker; nothing is linked or run.
- `library.py`, `library.sha256`: digests of the published archives and their files. The copies in this repository that the build uses have the same sources.
- `cases.json` (which symbol is which address), `compiled.json` and `bodies.bin` (compiled bodies, relocations, and what they refer to), `records.json` and
  `placed.bin` (bodies with their fields filled), `rebuild.py`, `offline.log`.

## Limits

- All 90 relocation fields are read from #115. `records.json` states for each what supports it: an equal text, a Location with equal file, line and column, a compiled
  callee with equal code, or an import. For 14 fields the compiled callee has another body than the one in #115 (`serialize_entry` for `u64`, and the four
  MessagePack writers); there only the name and the call position speak for the address.
- 0x2920320 and 0x44d3d10 have the same code apart from the operands, and so do 0x2922440 and 0x44d5f70. Each pair is compared with one compiled function.
- The unit count is that of our harness, not of the node. No owner, dependency tag or gate changes.

## Reproduce

    p=research/work-items/RE-011-i3917-bridge-plain-serde-json
    $p/build.sh OUT/votes votes && $p/build.sh OUT/vectors vectors      # about 30 seconds each, offline
    python3 -B $p/rebuild.py --compare votes=OUT/votes/objects vectors=OUT/vectors/objects
    python3 -B $p/rebuild.py --check && python3 -B $p/rebuild.py --self-test
