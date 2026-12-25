# RE-011 #3917: bridge functions of node #115 compiled with serde_json 1.0.152, and complete unwind records

- Component: `bridge`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- The identity gate stays false. No owner and no dependency tag changes.

## Question

1. 35 bridge windows were registered with bodies compiled against serde_json 1.0.140 or 1.0.154. The panic Locations of #115 fit no published release
   but 1.0.151 and 1.0.152. Does the same harness source give the same code with 1.0.152?
2. For some bridge functions the unwind ledgers did not compare the personality routine and the types of the exception table, or compared nothing. Does a
   compiled object have the whole record?

## Method

[stage.py](stage.py) links the harness of an existing packet into a scratch tree and changes one thing: the release of serde_json in its Cargo.toml files.
The source of the published 1.0.152 stands in `src/global-constants/vendor/serde_json-1.0.152`. No Rust source is edited. [run.sh](run.sh) builds each row of
[steps.tsv](steps.tsv) with rustc 1.95.0 offline for `x86_64-unknown-linux-gnu`; [match.py](match.py) keeps every compiled function that equals a counted
bridge function outside its relocation fields. `cross/` keeps the objects that would be linked, so no Linux linker or C compiler is needed; it is taken from
the draft of the compiled-instance audit of bridge (same issue). `--remap-path-prefix` gives the files of serde_json and std the paths that #115 shows.
[steps-unwind.tsv](steps-unwind.tsv) names further harnesses; only the unwind records are taken from those. Rows with `keep:` run a packet's own build unchanged.

[release.py](release.py) compares and places. **The relocation fields are filled with the destinations read from #115** (the owner's decision of
2026-12-17). For every field the packet records what the compiled operand refers to and whether that equals the destination in #115.

## Result

**34 of the 35 bodies (80,874 bytes) come out of the compiler with serde_json 1.0.152 and equal #115 outside their relocation fields.**
In each at least one panic Location of serde_json is equal in path, line and column, which the older releases could not give. 0x5afebd0 has no equal body yet and keeps its row.

| Relocation fields of the 34 bodies | 1,815 |
| --- | ---: |
| the compiled content equals what #115 has at the destination (bytes, object, Location, jump table, or code outside its own fields) | 1,464 |
| the operand reaches a function whose code in #115 is not the code compiled here | 275 |
| an import or undefined name; only the name is known | 76 |
| the compiled content contradicts #115 | 0 |

| Unwind records of bridge functions in the same objects | |
| --- | ---: |
| compared: range, call frame program, CIE, personality routine, exception table and its types | 262 |
| equal in every part | 259 |
| of these with an exception table | 80 |
| equal but for four more `DW_CFA_nop` bytes at the end: 0x3676390 0x3cecbf0 0x4526e40 | 3 |

| Function | Bytes | Step | Content equal | Other code | Name only |
| --- | ---: | --- | ---: | ---: | ---: |
| 0x1e0da40 | 2077 | structs-1 | 46 | 11 | 3 |
| 0x1e75780 | 16844 | bridge2-1 | 227 | 56 | 17 |
| 0x1ea8d00 | 2806 | structs-1 | 51 | 8 | 2 |
| 0x1ecde20 | 3546 | state-1 | 72 | 6 | 3 |
| 0x1ee1880 | 2044 | structs-1 | 40 | 7 | 2 |
| 0x1ee94c0 | 2297 | structs-1 | 46 | 6 | 2 |
| 0x1f541b0 | 2357 | structs-1 | 46 | 7 | 2 |
| 0x1f92800 | 2345 | structs-1 | 46 | 6 | 2 |
| 0x291ea40 | 922 | wave5 | 20 | 15 | 0 |
| 0x291f650 | 498 | wave3 | 15 | 5 | 0 |
| 0x2920830 | 361 | action-ser-12 | 12 | 2 | 0 |
| 0x29209a0 | 687 | bridge2-1 | 17 | 2 | 0 |
| 0x2921010 | 707 | encoders-16 | 18 | 0 | 0 |
| 0x2921360 | 820 | encoders-16 | 23 | 1 | 0 |
| 0x2921d70 | 859 | encoders-16 | 17 | 0 | 0 |
| 0x3f8fb30 | 2191 | structs-2 | 46 | 11 | 6 |
| 0x3ff0460 | 2883 | structs-2 | 51 | 8 | 3 |
| 0x40002b0 | 2421 | structs-2 | 46 | 7 | 3 |
| 0x403bcf0 | 2230 | structs-2 | 40 | 7 | 5 |
| 0x403eab0 | 2402 | structs-2 | 46 | 6 | 3 |
| 0x4053540 | 2354 | structs-2 | 46 | 6 | 3 |
| 0x40b5b20 | 16812 | bridge2-2 | 226 | 56 | 17 |
| 0x41004d0 | 3474 | state-2 | 72 | 8 | 3 |
| 0x44d27a0 | 814 | state-writer | 18 | 15 | 0 |
| 0x44d3100 | 498 | wave3 | 15 | 5 | 0 |
| 0x44d40e0 | 361 | action-ser-12 | 12 | 2 | 0 |
| 0x44d4250 | 687 | bridge2-2 | 17 | 2 | 0 |
| 0x44d50e0 | 820 | encoders-16 | 23 | 1 | 0 |
| 0x44d5790 | 859 | encoders-16 | 17 | 0 | 0 |
| 0x5afb5a0 | 932 | records-two | 30 | 5 | 0 |
| 0x5afca70 | 501 | pretty-6 | 18 | 1 | 0 |
| 0x5afd280 | 427 | records-two | 16 | 2 | 0 |
| 0x5afda20 | 597 | pretty-6 | 17 | 1 | 0 |
| 0x5afe610 | 441 | pretty-6 | 12 | 0 | 0 |

The registry rows of the 34 functions point to [placed.bin](placed.bin); the row that stood before is kept whole in `prior_candidate`. No raw-equal byte
is gained or lost. [comparison.json](comparison.json) has every field with its destination, class and compiled symbol.

## Limits

- *All destinations are read from #115.* An operand in the class "other code" is placed because #115 has it there. This packet does not show that the
  compiled call means that function.
- *Stand-in field types.* The harnesses of 0x291ea40, 0x291f650, 0x44d27a0, 0x44d3100 serialize fields whose types are placeholders; one compiled `serialize_entry`
  stands for up to seven functions of #115. The names of the fields and the code of the function itself are equal, the field types are not known from here.
  The same holds for the `collect_str` call of 0x2921360 and 0x44d50e0. `callee_names_that_lead_to_several_bodies` lists all 7 such names.
- *Other libraries.* Nothing but serde_json changes. The lock files of the harnesses also name indexmap 2.7.1, where #115 fits 2.10.0, and rmp 0.8.14 or 0.8.15,
  where the release is undecided. No Location in the 34 bodies names a file of those libraries, so these bodies neither confirm nor contradict them.
  bridge2-*, state-*, encoders-* and pretty-6 take `allocator-api2` from a small stand-in crate in RE-001-node115-alt-indexmap-dupkey-visitors, not from the published source.
- *1.0.151 or 1.0.152.* Both releases fit every Location of #115. 1.0.152 was compiled.
- *Another harness.* 0x29209a0, 0x2921010, 0x44d4250: the body comes from a harness other than that of the registered row; the text and Location operands are equal.
- The object files are not kept. `compiled.json` holds the code, fields and compared content that `match.py` took from them.

## Other packets touched

`rebuild.py --check` and the test of RE-001-i3917-bridge-{ethida,bridge2,bridge2-pretty}-serialize-raw-equal looked for their row one step behind the registered
one. They now follow `prior_candidate` to it. What they compare is unchanged.

## Reproduce

```
CARGO_TARGET_DIR=<folder> bash run.sh OUT     # compiles; needs rustc 1.95.0 and the vendored crates, no network
python3 -B release.py --collect OUT           # compiled.json, unwind.jsonl
python3 -B release.py --check                 # places and compares again from these two files and #115
python3 -B release.py --self-test             # corruption controls
```

[offline.log](offline.log) has the build summary, the check and the controls. Test: `tests/test_bridge_json_release_115.py`.
