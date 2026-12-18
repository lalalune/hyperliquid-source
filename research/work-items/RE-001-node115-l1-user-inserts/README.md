# RE-001 #3929 · Three user-key insertions behind six SeqMap readers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static VAs, exclusive ends. Starting from the [paired map census](../RE-001-node115-l1-oid-pairs/families.tsv)
at fc71328c9b4e4d7beeea7f71fff42860144302cd, which insertions can
be attributed to typed readers when different Rust types give identical code?

## Target observations and model attribution

| Modeled User value | Parent | SeqAccess and tuple reader | Copied | Insertion extent |
|---|---|---|---|---|
| BTreeSet of Token | 0x4adde80 | 0x4ed9ac0 → 0x4bc9c30 | 0x4ed80f0 | 0x4ee9060..0x4ee94de |
| SpotUserState | 0x4b71e30 | 0x4ede1e0 → 0x4a54140 | 0x4edb240 | 0x4eec740..0x4eecce2 |
| String | 0x4c173d0 | 0x4ee3030 → 0x4a0f5d0 | 0x4edf3a0 | 0x4eed930..0x4eeddb0 |

All three MessagePack parents are 2,433 bytes. Each matches the
corresponding object outside relocations and its two direct visitor
calls agree with the compiled symbols. The sequence path calls a
distinct tuple decoder before insertion. Those three decoder bodies
also match outside relocations, including the unwind checks. Both visitors
in each pair call 0x4efeeb0 and then the same insertion. [offline.log](offline.log)
records the six call sites and visitor extents. The six visitors still
differ in length. Their target edges and the compiled edges agree on
the model even though the instructions differ.

The Address to NonceSetDe tree model emits the **same** insertion
bytes as User to BTreeSet of Token. The tuple and caller evidence
supports the latter here. The [nonce study](../RE-001-node115-l1-nonce-pairs/README.md)
separately tests the deque model at 0x4ef04f0. Do not count both
instantiations at 0x4ee9060. The payload names are inferences.
These three additions are vendored indexmap code, allocated for research
to assets, orderbook and assets respectively. They add no first-party
members to the pinned 8,804-member proposal and no action-wire credit.

## Experiment and controls

[build.sh](build.sh) copies the existing MIT SeqMap harness and vendored
indexmap 2.10.0 into two independent build trees. It factors the same
build_hasher, hash and finish operations into a generic Rust function
to allow an out-of-line call. Substituting SeqMap for the pmr model's
L1Map forces a token-set instantiation. This experiment makes no claim
about the actual pmr schema. The harness lock changes only indexmap
2.7.1 to 2.10.0. Rust 1.95.0, ThinLTO, 16 release codegen units with five
for alt_state_decode, offline, no executable link or target execution.

| Start | FDE and STT_FUNC bytes | Raw equal | Equal outside fields | Fields | LSDA sites |
|---|---:|---:|---:|---:|---:|
| 0x4ee9060 | 1150 | 1041 | 1034 | 29 | 8 |
| 0x4eec740 | 1442 | 1330 | 1326 | 29 | 8 |
| 0x4eed930 | 1152 | 1060 | 1056 | 24 | 5 |
| Total | 3744 | 3431 | 3416 | 82 | 21 |

[users.py](users.py) checks both builds against the full target FDEs.
[census.json](census.json) keeps unmodified code bytes, object relocations,
resolved destinations, CFI and LSDA results. Only four-byte PC32,
PLT32 and GOTPCREL fields with addend -4 are masked on the insertions.
Each field mutation passes masking but changes its resolved destination.
Four code mutations per insertion fail outside the mask. Temporary path
lengths and hashes are omitted from source Location metadata after checking
the suffix, crate, line and column. Crate disambiguators and LLVM and
anonymous symbol hashes are removed from symbol names for replay.
[bodies.bin](bodies.bin) concatenates the three original object bodies.

The shared hash at 0x4ef4560 matches in 359 of 363 bytes with one
call to 0x4ecead0. That 471-byte writer still differs at +35. Reserve
helpers 0x5963980 and 0x5963800 match outside relocations. The tree
drop 0x5246b60 measures 730 compiled versus 849 target bytes, and
0x4e51660 measures 154 versus 276. GOT targets and eleven panic
Locations per insertion are checked, with no claim of independent
placement or complete callee, data or vtable identity. The FeeUserState
control at 0x4ef16f0 has the same 1,146-byte length but 52 differences
outside relocations. Next trace its tuple reader from 0x4ee2880.
No denominator or gate edit.

## Replay

Run at repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-user-inserts
bash "$p/build.sh"
python3 "$p/users.py" >work/user-inserts.log
cmp "$p/offline.log" work/user-inserts.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
