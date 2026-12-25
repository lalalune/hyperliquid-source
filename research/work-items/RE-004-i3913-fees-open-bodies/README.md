# RE-004 #3913: four bodies near the fees that are not matched yet

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. MIT. The node is read as data;
no node, harness or rebuilt program is run or linked. rustc 1.95.0, no added passes, no edited library.

**None of the four is a match. No window is registered, no owner is changed and nothing here counts for a gate.** The
packet keeps the nearest compiled candidate of each, its true distance and what has been excluded.

| Node function | Bytes | Built | Different instructions (node / built) | Owner by `RE-004-i3913-fees-callee-owner-evidence` |
| --- | ---: | ---: | --- | --- |
| `0x297b000` reader of the userFees reply | 1,880 | 1,895 | 9 of 391 / 10 of 392 | info-api |
| `0x237c590` collect of its 15 daily rows | 340 | 460 | 48 of 92 / 77 of 121 | info-api |
| `0x2bed270` third copy of reassess_fees | 2,610 | 2,578 | 79 of 561 / 76 of 558 | fees (`RE-004-i3913-fees-reassess-third-copy`) |
| `0x4e386d0` rmp 0.8.15 `write_sint` | 2,193 | 2,191 | 136 of 528 / 119 of 511 | foundation, vendored-crates |

Counted without `nop`, branch targets and `rip` offsets ([results.json](results.json), [offline.log](offline.log)).
Relocation fields, unwind records and constants of these bodies are not compared; that is for a match.
[cases.json](cases.json) names object, symbol, harness, `--cfg` flags and codegen units of each candidate. The objects are
unchanged rustc output. The `cfg` names select spellings that were tried; they are not claims about the node.

## What separates them, and the next step

- `0x297b000`: with two direct callers in the same unit (as `0x2a41e60` in the node) the function no longer returns its
  result pointer, as in the node; with the link copied inside the struct literal its frame has the node's 0x1f8 bytes.
  Left: the tag of the link is reloaded in three places instead of one, one block sits behind a loop, and two cold panic
  blocks are swapped. Its search `0x35bdc20` compiles equal. Next: the spelling of the fields after the link.
- `0x237c590`: the node reads the range before the allocation and has no second capacity check; the build has both.
- `0x2bed270`: the source of `RE-004-node115-fees-reassess` with both steps of the change list in one function, one state
  layout and a second user of the user map gives the same calls and blocks; `RawTable::find` stays a function and equals
  `0x26fe590`, as in the node. Without register names 25 instructions differ (node and built together). This is a compiled
  confirmation that the three functions share one source, not a match.
  About 90 builds (2 to 20 units, filler modules, indexmap 2.7.1 and 2.10.0) show that the rest depends on what shares a
  unit with the function. Each feature of the node occurs in some build, never all in one:
  the code up to the loop over the changes is identical (stack offsets and alignment aside) with 9 units and `f0 f2 f3`,
  where the drop of the iterator is a call; the drop has the node's form in builds with 2 to 5 units, where `find` or
  `or_default` is inlined; `or_default` is a large function, as `0x26f6360`, with 3 to 5 units.
  Next: a layout in which the drop of the deque shares the unit of the function, while `find` and `or_default` with
  `insert_unique` are in others. More index maps of other types (up to four) did not give it.
- `0x4e386d0`: the node writes the result marker as one byte, the build as eight. The neighbour `0x4e38270` was matched only
  with an added compiler pass; that recipe is not used here, because such a body counts as open.

## Reproduce

```sh
p=research/work-items/RE-004-i3913-fees-open-bodies
python3 -B $p/compare.py
python3 -m unittest tests.test_fees_open_bodies_115
```

To compile a candidate again, run in `$p/<harness>`, with its flags and units from cases.json:

```sh
T=x86_64-unknown-linux-gnu
RUSTFLAGS="-Csave-temps -Clinker=true -Awarnings --cfg d2 --cfg i1" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
cargo +1.95.0 build --offline --release --target $T --target-dir "$(mktemp -d)" \
  --config "target.$T.jemalloc.rustc-link-lib=[\"jemalloc\"]" --config "target.$T.jemalloc.rustc-cfg=[\"prefixed\"]"
```

These commands were run in the draft folders on a macOS host, once per candidate, not from this folder.
Controls: every candidate against the other three node functions.

The harness `reader` also has a fee schedule (`l1/src/schedule.rs`, 890 bytes built). Its node function `0x2ed6590` (888
bytes) is matched by `RE-015-i3921-functions-r3d-115`; use that source.
