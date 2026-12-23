# RE-005 #3912 · Ten buffered SetPerpDex vote readers match

- Component: action-wire (the generic bodies are serde code, so the windows carry `dependency: vendored-crates`)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Static comparison only. No captured code was executed. No gate change.

[RE-005-i3912-dex-vote-readers](../RE-005-i3912-dex-vote-readers/) rebuilt the ten serde `Content` readers of the five
`VoteGlobalAction::SetPerpDex*` struct variants with wrong lengths and left open why. Which build setting separates
them from #115?

## Result

The ThinLTO import limit. That packet passed `-import-instr-limit=200` to LLVM. With 300 and otherwise the same source and
flags, all ten readers have the target length, and every byte outside the ELF relocation fields agrees.

| Variant | rmp_serde error | json error |
|---|---|---|
| TransferLimits | 0x3adbc20..0x3adce4a, 4650 | 0x3b1cc30..0x3b1da39, 3593 |
| OpenInterestSzCapPerPerp | 0x3b23030..0x3b23f06, 3798 | 0x3b019d0..0x3b025bf, 3055 |
| OpenInterestCap | 0x3b26da0..0x3b27c76, 3798 | 0x3ac23f0..0x3ac2fdf, 3055 |
| DailyPxRange | 0x3aeef40..0x3aefe23, 3811 | 0x3afb0b0..0x3afbc32, 2946 |
| MaxNUsersWithPositions | 0x3ad8650..0x3ad9526, 3798 | 0x3b179b0..0x3b1859f, 3055 |

Total 35,559 bytes in ten whole FDEs: 32,567 equal raw, 32,263 of 32,263 equal outside 824 four-byte relocation fields
(PC32, PLT32, GOTPCREL). No instruction bytes are rewritten and no field is filled in. The CIE, CFI program and LSDA of
each reader also agree (`tools/unwind_compare_115.py` comparison used by the earlier packets).

## Observations

- Each reader is called once by the dispatcher for its error type (0x4689590 or 0x4684ce0). `offline.log` has the call
  sites, FDE and LSDA addresses and body hashes.
- Literals, jump tables and expectation strings are compared with the target through the operand. Each body refers to its
  own `struct variant VoteGlobalAction::SetPerpDex.. with N elements` slice and to none of the other nine.
- The `Expected` vtables are compared by contents, and their function pointers by body. This keeps `u64`, `usize` and
  nonzero `u64` visitors apart. Two panic locations agree on crate, file, line and column (`z_vendor/serde/src/private/de.rs`).
- 36 of 38 helpers called by the readers agree outside their own fields in the same build. 0x396fb20 (the MessagePack u64
  visitor, 610 against 595 bytes) and 0x3b638e0 (`VoteGlobalAction` drop glue, 841 against 811) do not. Separate builds in
  the earlier packets reproduce both. No new credit is taken for helpers.

## Inference and unknowns

- A higher limit lets ThinLTO import more of the drop glue before the late simplification passes, which changes how
  the flag and the `None` test of the optional dex name are combined in the cleanup block. The limit is a build
  device that reproduces the inlining. It is not a claim that the node was built with this option: a different crate split
  has the same effect. rustc 1.95 uses the LLVM default of 100 unless told otherwise.
- Limits 300, 500, 700 and 1000 all gave ten matching lengths and mnemonic sequences in scratch builds. 100 and 200 gave the
  old lengths. 0 and 10 are far off.
- Field types come from the earlier packet: `usize` for `m` of MaxNUsersWithPositions and nonzero `u64` for `r` of DailyPxRange.
  Original names of the wrappers, units and accepted message limits stay open.
- 0x3a6f630 (`VoteGlobalVaultModification`, 8273 bytes) is not solved by this: its two flagged optional strings need
  different forms in the same body (limit 200 gives 8271, limit 300 gives 8275).

## Controls

`check.py` changes every single byte of every body: a change outside the fields fails, one inside does not. It drops the
first field and shifts or extends the extent by one byte, and each of these fails. `control.log` is the build with
limit 200, where all ten differ in length.

## Reproduce

Python 3.12, pyelftools, rustc and cargo 1.95.0, from the repository root. The first build also makes the locked
dependency build in `work/deps79`.

```sh
p=research/work-items/RE-005-i3912-buffered-dex-vote-match
sha256sum artifacts/node/115/hl-node
bash "$p/build.sh" work/dv1 work/deps79
bash "$p/build.sh" work/dv2 work/deps79
bash "$p/build.sh" work/dv200 work/deps79 200
python3 -B "$p/check.py" --build work/dv1 work/dv2 | diff "$p/offline.log" -
python3 -B "$p/check.py" --control work/dv200 | diff "$p/control.log" -
python3 -B "$p/check.py" | diff "$p/offline.log" -
python3 tools/run_tests.py --only tests/test_action_wire_buffered_dex_votes_115.py
```

Next: search the other action builds with higher import limits, and find what separates the two optional strings in 0x3a6f630.
