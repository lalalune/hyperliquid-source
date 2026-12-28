# RE-002 #11364 and RE-001 #3906 · Cleanup during MessagePack row collection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which failures can share cleanup? For eight previously placed visitors
the new comparison associates 37 protected calls with their landing pads.
All 7,293 instruction bytes match after 120 four-byte placements. The
eight compiler frames match the complete registry comparison including
the exception tables and padding. These are eight new unwind verdicts.
The bodies already counted towards code coverage.

## Observations

The dispatchers are 2,073 bytes long. Each map call starts at caller
offset 0x135 and each sequence call at 0x1e3. The last two columns are
decimal byte offsets from the visitor start, read from the exception table.

| Visitor | Caller | Form | Probe | Bytes | Fields | Decode fails | Growth fails |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: |
| 0x5969cc0 | 0x4affe20 | map | [validator](../RE-001-node115-l1map-rmp-visitors-validator-state/) | 1,218 | 21 | 1191 | 1167 |
| 0x596a310 | 0x4b94970 | map | [EVM](../RE-001-node115-l1map-rmp-visitors-evm/) | 935 | 12 | 897 | 897 |
| 0x597cec0 | 0x496f2b0 | map | [hinted](../RE-001-node115-l1map-hinted-rows/) | 853 | 13 | 815 | 815 |
| 0x59804d0 | 0x48d96f0 | map | hinted | 750 | 12 | 708 | 708 |
| 0x59807c0 | 0x48b6d00 | map | [EVM, four units](../RE-001-i3912-l1map-rmp-evm-cgu4/) | 1,102 | 19 | 1075 | 982 |
| 0x5983b50 | 0x4b84760 | map | EVM | 979 | 17 | 952 | 931 |
| 0x5998880 | 0x4b94970 | sequence | EVM, four units | 737 | 10 | 699 | 699 |
| 0x59abe70 | 0x4b84760 | sequence | EVM | 719 | 16 | 692 | 671 |

Four shared pads test the capacity before deallocation. The size
calculation uses a stride of 64 in both visitors called by 0x4b94970,
32 in 0x597cec0 and 20 in 0x59804d0. Unwinding then resumes.

In the other four cases the growth pad first saves the exception in
rbx, calls a destructor and jumps to the decode pad plus three bytes.
The branch skips the second save of rax. The destination then drops
the vector. The two visitors reached from 0x4b84760 agree on both
destructors, 0x594ceb0 followed by 0x594db20. The corresponding pairs
are 0x5946dd0 and 0x594a0b0 in the validator visitor, and 0x594d070
and 0x594fdb0 in 0x59807c0. All ten action-1 calls in the eight
visitors lead to pads calling the same slot, 0x64df4c0 to 0x1680cab.
The compiler names that callee `panic_in_cleanup`.

The Rust probes explain the extra call as releasing a decoded row
or value held separately during vector growth. The inferred names
and types are examples consistent with the bytes. In particular,
only two of seven measured callees in the earlier 0x59807c0 probe
had matching sizes. No callee identity, component completion or
whole-node equivalence follows from these eight comparisons.

## Reproduction

From the repository root with the #115 artifact, pinned Rust toolchain
and locked crates available offline, run

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-visitor-cleanup
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_visitor_cleanup_115.py
```

[Build](build.sh) saves release ThinLTO objects and suppresses final
linking. The validator workspace uses 16 units, the hinted workspace
uses its release defaults and EVM uses its release defaults and four
units. The EVM lock needs cached registry crates including once_cell
1.21.4. A completely empty Cargo home lacked that dependency. No
captured executable was run.

[Replay](replay.py) checks the original census digests and
[placement records](../RE-001-node115-agy-foundation-relocation-fields/),
decodes each reference, verifies the caller edges, slots, literals and
resume import, and compares every byte after applying the relocations.
There are no further instruction masks. The shared frame comparator
checks range, CFA program, CIE, personality, LSDA and types.
[Raw records](records.json) include the compiler symbols, object
bodies, relocation names, addends and frames. [Protected calls](protected.json)
list instruction offset, compiler role, callee address, landing offset
and action in that order. See [the offline log](offline.log) and
[registry rows](results.tsv).
