# RE-001 · MessagePack readers of three state records (#3906)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The library of `RE-001-node115-state-json-readers` read through `rmp_serde::from_slice`,
with corrected types for three records.

#H Observations

| Function | Bytes | Raw-equal | Reader | Attribution |
|---|---:|---:|---|---|
| 0x1b3cc20 | 4,846 | 4,511 | `PriorityGasPaid` struct (`any_inner`) | evm |
| 0x1c4ecd0 | 4,767 | 4,475 | `UserBalance` struct (`any_inner`) | assets |
| 0x18b0dc0 | 1,944 | 1,840 | `next_key` of the `MedianStreamTracker` field visitor | foundation (vendored-crates) |

Every byte outside the recorded relocation fields is equal, 11,557 bytes in 3
complete unwind ranges, on two clean builds. The relocation fields are not
filled in: the count of raw-equal bytes is what the unlinked object happens to
share with the target.

What fixed each one (the readers pass the quantity name and its length to the
newtype reader, so the types can be read from the operands):

* `UserBalance`: `e` is `UsdcBigSpotNtl` (length 14), `t` and `h` stay `Wei`. Of
  the three single-field variants, only `e` gives the target.
* `PriorityGasPaid`: `w` is `Wei`, `u` is `UsdcNtl`, `C` and `P` are
  `UsdcNtli` (lengths 3, 7, 8, used 2, 2 and 4 times across the map and sequence paths).
* `MedianStreamTracker`: unknown keys are ignored (the field visitor answers 3
  for them, and an empty result is tag 4), and the field order is `v`, `m`, `b`
  (`m` gives 1, `b` gives 2, `v` gives 0).

Negative control (in `offline.log`): with the earlier definitions none of the
three targets matches; the closest functions are 1,875, 4,831 and 4,766 bytes.

#H Other changes in the harness

* `Date` wraps `chrono::NaiveDate` (vendored chrono 0.4.38, features serde and
  alloc). The JSON date reader of #115 (0x1e3d990) expects "a formatted date
  string" and calls the `NaiveDateVisitor` of chrono. With this definition the
  `(Date, AddCrossScaledVlm)` tuple reader also compiles equal to 0x1a13720, which
  `RE-002-node115-serde-family-b` registered before this packet; it is not
  registered again here.
* Three readers of the JSON packet (PerpDex, LocusMisc, EpochTracker) were
  compared again in a scratch JSON build with these definitions and kept their
  size and instruction sequence. The other five were not checked, and none of
  this is part of the replay here.

#H Inferences and limits

* Type and field names are the serde names in #115. The Rust paths are the
  names used by the harness.
* Call targets are checked to be function starts, constants by content and
  jump tables by arm. Which function each call reaches is not checked.
* The `next_key` is generic rmp-serde code with no record text, so the census
  tags it as a dependency instance.
* Copies of these functions (0x3077410, 0x48a4280, 0x3094130, 0x4b1e100,
  0x3039cb0, 0x488a040) are left to the hourly copy registration.

#H Replay (Linux x86-64 host)

```sh
P=research/work-items/RE-001-node115-state-rmp-readers
python3 $P/replay.py --build work/state-rmp
python3 $P/replay.py --verify --rebuild work/state-rmp
python3 -m unittest tests.test_alt_state_decoders_115.StateRmpReaders
```

`offline.log` holds the compiler version, two clean builds, the comparison and
the negative control.
