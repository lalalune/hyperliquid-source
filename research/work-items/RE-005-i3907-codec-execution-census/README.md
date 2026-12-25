# RE-005 #3907: which functions of the closed serialization inventory have run in an emulation packet

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is read as data and never executed.
- Reference commit: origin/main `d40ce4420b`.
- Claim status: measured. The 337 functions, their extents and roles are those of
  `RE-005-node115-serialization-codec-closure/inventory.tsv`.
- Question: the issue's behaviour criterion covers the whole codec, so which functions have no behaviour evidence yet?

A function counts as run when a verifier interpreted at least one of its instructions from the unmodified bytes of
#115 and exited 0. An address that a packet only names does not count, and neither do runs on patched bytes.

| Role | Functions | Never run | Bytes never run |
| --- | ---: | ---: | ---: |
| decoder | 120 | 0 | 0 |
| encoder | 148 | 0 | 0 |
| entry | 28 | 5 | 8,939 |
| varint | 11 | 0 | 0 |
| fork error formatting | 19 | 15 | 5,045 |
| drop glue | 9 | 8 | 986 |
| codec, coder not traced | 2 | 0 | 0 |

32,097 of 41,408 instructions ran, in 42 verifiers. Every decoder and encoder of the inventory has now run. The rows
with `executed` 0 in `functions.tsv` are the open list: 15 `core::fmt` helpers of the fork's error types, 8 drop glue
functions, and the 5 entries that read a frame from a socket before they decode it (`0x26fe940`, `0x26ff210`,
`0x26ff830`, `0x27005e0`, `0x4e48760`).

## Files

- `executed.tsv`: per verifier and function, the runs of executed instructions as offsets from the function's start.
- `functions.tsv`: per function, instructions, executed instructions and number of verifiers.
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
of functions that have run. One that could not start emulates `0x5821720`, which has run too. So these 29 do not
shorten the open list.

## Controls

`verify.py` rebuilds `functions.tsv` from `executed.tsv` and the target's instruction boundaries. It rejects a run that
ends inside an instruction and notices a dropped row. `--trace` runs one verifier again and compares. `--add` runs a
verifier and adds its rows.

## Reproduce

```sh
P=research/work-items/RE-005-i3907-codec-execution-census
python3 -B $P/verify.py
python3 -B $P/verify.py --trace research/work-items/RE-005-i3907-scalar-encoder-emulation/verify.py
```

## Unknowns and limits

- Candidates were chosen by a text search: scripts that name an address of the inventory and call an interpreter.
  A verifier that the search missed could cover more. The open list is an upper bound.
- One executed instruction is enough to leave the open list. It does not mean that every branch was tested;
  `functions.tsv` gives the instruction counts.
- The hook recognises interpreter classes by their methods. Runs in compiled helpers are not seen.
