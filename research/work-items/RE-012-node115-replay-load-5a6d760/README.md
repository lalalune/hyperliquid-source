# RE-012 #3927 | Replay cold quorum load at 0x5a6d760

Component `node-runtime`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `f0b1f97c848b4c29f4d41b7ff1fe7a1d97b87b38`.
This packet extends the MIT [partial loader model](../RE-012-node115-replay-cold-quorum-load/README.md)
without changing that experiment. One new relocation-qualified window. No gate requested.

## Reproduce

From repository root with rustc 1.95.0 (59807616e), Python 3.12, Capstone
5.0.7 and pyelftools 0.33, use two fresh output directories under work.

```sh
d=research/work-items/RE-012-node115-replay-load-5a6d760
python3 -B "$d/build.py" work/proof1
python3 -B "$d/build.py" work/proof2
python3 -B "$d/census.py" --build work/proof1
python3 -B "$d/census.py" --build work/proof2
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node_runtime_replay_cold_quorum_load_115
objdump -d -Mintel --start-address=0x5a6d760 --stop-address=0x5a6db2a artifacts/node/115/hl-node
```

[build.py](build.py) reuses the previous packet's locked vendored model,
driver and release profile (opt-level 3, unwind, checked overflow, ThinLTO,
4 CGUs, tikv-jemallocator). It compiles [node.rs](node.rs) in the driver's
module with `-Zshare-generics=no -Csave-temps`. Neither binary runs. The
[offline checks](offline.log) compare two fresh objects with [bodies.bin](bodies.bin)
and [census.json](census.json). Use `--build work/proof1 --write` to regenerate
both files. The census exports build_delta for tools/register_census_delta.py.
Shard only the added row into fp-node-runtime.json, then run make catalogue.

## Evidence

All addresses are ELF VAs. The incoming R_X86_64_RELATIVE at 0x64e7450
points to 0x5a6d760. The unique overlapping FDE at 0x13aa048 covers
[0x5a6d760, 0x5a6db2a). Its length agrees with the complete post-LTO
STT_FUNC. The 76 bytes of the model's .gcc_except_table section match
at the FDE's LSDA 0x3e9464. Of the 84 FDE bytes, all 72 outside the
CIE backlink (4..8), initial PC (8..12) and LSDA pointer (17..21) match.
The latter two fields have PC32 relocations in the object. The target
CIE uses personality slot 0x64efa28. No CIE or personality equivalence claim.

The target formats the replay_deploy_cold_quorum JSON path with the
height and the directory from the lazy config. Location pointers
0x64b8b50 and 0x64b8b68 name node/src/node.rs at 1012:9 and 1013:14.
The call to 0x50db0f0 returns the optional configuration or an error.
The error takes the unwrap failure path. Absence bypasses construction.
On success 0x5a6d8fc calls 0x5647da0 with the 30-byte greeting label.
At 0x5a6d95b the height reload precedes the 80-byte configuration copy.
The store at 0x5a6d9c1 puts it at payload +0x98. The preceding word
is unwritten here. At 0x5a6da92 the allocation failure branch saves
rsp+0xd0, 16 bytes past the two reference counts, for the direct
cleanup at 0x5a6dacc. The other unwind edge at 0x5a6dab4 drops the
configuration. Helpers 0x5a50710 and 0x5a4fc10 already have separate
wave 7 and wave 5 comparisons and receive no duplicate credit.

## Implementation and comparison

The earlier 967-byte model aligned 181/184 instructions. Grouping the
unwritten word and height into a trailing pair initialized before cfg
reproduces the load order. Owned gives the payload its own out-of-line
destructor. Its take consumes the optional value once. Compiling it in the
binary crate gives a direct call. This models the observed ABI. The pair
and wrapper are layout hypotheses, not recovered type names.

| Complete functions | Raw equal | Relocation-qualified only | Unmatched |
| --- | --- | --- | --- |
| 1 | 0 | 1 | 0 |

872/970 byte positions match raw. All 850 outside 30 four-byte object
PC32, PLT32 and GOTPCREL fields match. No internal branches are masked.
The report retains the raw differing offsets, ordered ELF relocation
records, corresponding destination VAs and the dynamic edges checked.
Each target displacement must resolve to its expected VA, including
repeated calls. These are observed bindings, not a prediction of link
placement. One low-bit flip at each of 970 positions, a truncated source
and an extended target are rejected. The previous partial build remains
a negative control.

## Results and limitations

The comparison covers only the loader. The path reader, constructor,
destructor implementation, lazy initializer, allocator, formatting,
error vtable dispatch, dynamic memcpy provider and runtime unwinding
remain outside it. Data pointers and selected literals are checked,
not the full vtables or static data. No whole-component denominator,
whole-node identity or runtime behavior follows. Next trace the return
fields and ownership transitions in 0x5647da0 against its other callers.
