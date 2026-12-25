# RE-005 #3907: which functions of the closed serialization inventory have run in an emulation packet

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is read as data and never executed.
- Reference commit: origin/main `b2feeec38f`.
- Claim status: measured. The 337 functions, their extents and roles are those of
  `RE-005-node115-serialization-codec-closure/inventory.tsv`.
- Question: the issue's behaviour criterion covers the whole codec, so which functions have no behaviour evidence yet?

A function counts as run when a verifier interpreted at least one of its instructions from the unmodified bytes of
#115 and exited 0. An address that a packet only names does not count, and neither do runs on patched bytes.

| Role | Functions | Never run | Bytes never run |
| --- | ---: | ---: | ---: |
| decoder | 120 | 0 | 0 |
| encoder | 148 | 0 | 0 |
| entry | 28 | 0 | 0 |
| varint | 11 | 0 | 0 |
| fork error formatting | 19 | 0 | 0 |
| drop glue | 9 | 0 | 0 |
| codec, coder not traced | 2 | 0 | 0 |

35,883 of 41,408 instructions ran, in 45 verifiers. Every function of the inventory has now run.

Correction: earlier versions said that five entries (`0x26fe940`, `0x26ff210`, `0x26ff830`, `0x27005e0`, `0x4e48760`) read
a frame from a socket. They get the bytes of a complete frame. The clock and tokio's `block_in_place` are what they add
(`RE-005-i3907-limited-decode-emulation`).

## What has not run

`causes.py` sorts the other 5,525 instructions by the control flow of each function.

| Role | Padding | Unwind | Stop | Open |
| --- | ---: | ---: | ---: | ---: |
| encoder | 152 | 21 | 125 | 2,769 |
| entry | 0 | 380 | 282 | 571 |
| decoder | 31 | 811 | 113 | 155 |
| codec, coder not traced | 0 | 0 | 0 | 20 |
| drop glue | 5 | 68 | 0 | 2 |
| fork error formatting | 1 | 19 | 0 | 0 |
| all | 189 | 1,299 | 520 | 3,517 |

Unwind code is reached only from a landing pad. "Stop" code ends in a call that does not return. "Open" code returns, so
an input could matter. `unrun.tsv` lists its ranges. One large part was looked at: in the ordered-map writer `0x51ffde0`
it walks trees with more than one level, and the values encoded so far have small maps.

## Files

- `executed.tsv`: per verifier and function, the runs of executed instructions as offsets from the function's start.
- `functions.tsv`: per function, instructions, executed instructions and number of verifiers.
- `unrun.tsv`: per function, the unexecuted instructions by kind and the ranges of the open ones.
- `not_counted.tsv`: 29 verifiers that were tried and did not exit 0 here, each with the cause. The files belong to
  other packets and were not changed.

| Kind | Verifiers |
| --- | ---: |
| needs arguments, mostly outputs of compiled Rust probes | 12 |
| registry row gone from `research/byte-windows.json` | 6 |
| stale pin of a tool | 3 |
| rebuild drift: link addresses, displacements | 2 |
| object against linked bytes | 2 |
| missing file | 2 |
| moved script | 1 |
| missing Python module | 1 |

No cause shows a difference in the target's behaviour. In the two drifted packets the recorded behaviour, inputs and
target sections are equal and only the link layout of the rebuilt crate differs. The limb reader differs from the
registered body only inside link fields. Packets that stop before they measure stay unmeasured.

All 29 were traced up to the point where they stop. Six had run functions of the inventory, all of which are on the list
of functions that have run. One that could not start emulates `0x5821720`, which has run too.

## Controls

`verify.py` rebuilds `functions.tsv` from `executed.tsv` and the target's instruction boundaries. It rejects a run that
ends inside an instruction and notices a dropped row. `--trace` runs one verifier again and compares. `--add` runs a
verifier and adds its rows. `causes.py` stops if an instruction is reached by nothing, except a trap behind a call that
does not return, or if the kinds do not add up to all unexecuted instructions.

## Reproduce

```sh
P=research/work-items/RE-005-i3907-codec-execution-census
python3 -B $P/verify.py
python3 -B $P/causes.py
python3 -B $P/verify.py --trace research/work-items/RE-005-i3907-scalar-encoder-emulation/verify.py
```

## Unknowns and limits

- Candidates were chosen by a text search: scripts that name an address of the inventory and call an interpreter.
  A verifier that the search missed could cover more.
- One executed instruction is enough for a function to count as run. It does not mean that every branch was tested.
- "Open" is an upper bound: some of these paths may need a state that no caller creates.
- `causes.py` follows direct jumps and jump tables of 32-bit offsets. A callee counts as not returning only by the layout
  after one of its calls, so a missed one moves instructions from "stop" to "open".
- The hook recognises interpreter classes by their methods. Runs in compiled helpers are not seen.
