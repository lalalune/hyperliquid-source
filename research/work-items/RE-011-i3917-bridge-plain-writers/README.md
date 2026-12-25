# RE-011 #3917: twelve MessagePack writers of the bridge, from unedited rmp and rmp-serde

Component `bridge`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.

## Question

These twelve bodies were registered from builds with edited copies of rmp 0.8.15 or rmp-serde 1.3.0: `#[inline(never)]` on `write_str`, `write_array_len`,
`write_map_len`, `serialize_newtype_variant` or `serialize_f64`. #115 calls these functions; small probes inlined them.
Does an unedited library give the same code?

## Result

**Yes. The edits stood in for a wrong output type.** The old probes wrote into `&mut Vec<u8>`. The writers that #115 calls check `finish_grow` for an error:
their output is `rmp_serde::encode::FallibleWriter`, the private type behind `rmp_serde::to_vec` and `to_vec_named`. Through these two functions the
writers are large enough (735 and 1,307 bytes) that the compiler keeps them out of line by itself.

| Build (rustc 1.95.0, 16 units, thin LTO) | Functions |
| --- | --- |
| `plain`: no flag | 0x367d890 0x367e750 0x367ee80 0x367f100 0x3680740 0x36811f0 0x3682ea0 0x3683170 0x44d39a0 0x44d6240 0x536b800 |
| `address`: no flag; the account of a vote is a newtype `Address` | 0x536a470 |

- 7,288 bytes equal outside 149 relocation fields; all twelve unwind records equal; every text operand equal.
- Every call to a function of rmp or rmp-serde reaches a function of #115 that is registered under the same name; #115 has two copies of three of them.
- Where a vote state calls the writer of its own vote value, #115 calls the function matched here for that value: 0x3680740 to 0x44d6240, 0x3682ea0 to 0x44d39a0,
  0x536a470 to 0x5afe850 (its body is in [plain-serde-json](../RE-011-i3917-bridge-plain-serde-json/README.md)).
- All 19 vendored libraries equal their published archives file by file ([vendored.txt](vendored.txt), written by `vendored.py` of
  [reader-types](../RE-011-i3917-bridge-reader-types/README.md)). The lock file names no registry.

The `plain` build also contains the five trackers 0x3683980, 0x3683bd0, 0x36842c0, 0x3685970, 0x3685e30 and the seven buffered bodies of
[the older probe](../RE-001-i3917-bridge-vote-tracker-serializers/README.md), equal outside their fields. Their rows are not changed here.
An earlier form of this probe gave the same bodies with 6, 7, 8, 9, 10, 11, 13, 14 and 16 units.

## Limits

- For 0x367d890, 0x367f100, 0x3683170 and 0x536b800 the code and texts fit, but which vote type and tracker each belongs to is not shown.
- The names of the vote types, and the key and signature types, are ours. `payloads` in the probe gives each vote value a second caller, as #115 has for 0x5afce10.
- Not solved here: 0x420ccf0 (needs `write_f64` inside `serialize_f64`) and 0x5afe9a0.

## Reproduce

```sh
P=research/work-items/RE-011-i3917-bridge-plain-writers
python3 -B $P/verify.py                            # no build
python3 -B $P/verify.py --build work/a work/b      # two clean builds in new directories
```

The registry rows point to the bodies with filled fields and keep the row that stood before; the unfilled bodies are in `bodies.bin`. The fields are filled in
[the relocation packet](../RE-011-i3917-bridge-plain-writers-relocations-final/README.md).
