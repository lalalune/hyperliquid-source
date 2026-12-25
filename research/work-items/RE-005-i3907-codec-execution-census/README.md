# RE-005 #3907: which functions of the closed serialization inventory have run in an emulation packet

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is read as data and never executed.
- Reference commit: origin/main `83abd07ac8`.
- Claim status: measured. The 337 functions, their extents and roles are those of
  `RE-005-node115-serialization-codec-closure/inventory.tsv`.
- Question: the issue's behaviour criterion covers the whole codec, so which functions have no behaviour evidence yet?

A function counts as run when a verifier interpreted at least one of its instructions from the unmodified bytes of
#115 and exited 0. An address that a packet only names does not count, and neither do runs on patched bytes.

| Role | Functions | Never run | Bytes never run |
| --- | ---: | ---: | ---: |
| decoder | 120 | 27 | 18,026 |
| encoder | 148 | 3 | 1,024 |
| entry | 28 | 10 | 10,960 |
| varint | 11 | 0 | 0 |
| fork error formatting | 19 | 15 | 5,045 |
| drop glue | 9 | 8 | 986 |
| codec, coder not traced | 2 | 2 | 491 |

27,238 of 41,408 instructions ran, in 39 verifiers. The rows with `executed` 0 in `functions.tsv` are the open list.
The encoders are `0x2787e80`, `0x2cd7fb0` and `0x2e37360`. The largest open bodies are the decoder `0x2b6aea0`
(3,145 B) and the entries `0x26fe940`, `0x26ff830`, `0x27005e0`, `0x26ff210` and `0x4e48760`.

## Files

- `executed.tsv`: per verifier and function, the runs of executed instructions as offsets from the function's start.
- `functions.tsv`: per function, instructions, executed instructions and number of verifiers.
- `not_counted.tsv`: 29 verifiers that were tried and did not exit 0 here, with exit status and last line. Some need
  arguments or missing build inputs; others fail on main because a file or registry row they pin has changed. They
  were not investigated.

## Controls

`verify.py` rebuilds `functions.tsv` from `executed.tsv` and the target's instruction boundaries. It rejects a run that
ends inside an instruction and notices a dropped row. `--trace` runs one verifier again and compares.

## Reproduce

```sh
P=research/work-items/RE-005-i3907-codec-execution-census
python3 -B $P/verify.py
python3 -B $P/verify.py --trace research/work-items/RE-005-i3907-scalar-encoder-emulation/verify.py
```

## Unknowns and limits

- Candidates were chosen by a text search: scripts that name an address of the inventory and call an interpreter.
  A verifier that the search missed, or one of the 29, could cover more. The open list is an upper bound.
- One executed instruction is enough to leave the open list. It does not mean that every branch was tested;
  `functions.tsv` gives the instruction counts.
- The hook recognises interpreter classes by their methods. Runs in compiled helpers are not seen.
