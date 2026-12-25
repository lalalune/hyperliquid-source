# RE-012 #3911 · Which transport functions of node #115 have run in an emulation packet

- Component: `transport`, Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  The binary is read as data; its instructions run only in the interpreters of this repository.
- Question: the behaviour criterion covers the whole component, so for which functions is there no behaviour evidence yet?
- Change types: non-ui. Test results: [offline.log](offline.log). No gate and no window changes.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| run | 63 | 62,445 |
| **never run** | **175** | **86,472** |
| all | 238 | 148,917 |

9,901 of 33,254 instructions have run, in 21 verifiers. The five large pollers have run (0x5ab4390, 0x2b788e0, 0x2b7a290,
0x5ab5be0, 0x5ab2e60). [functions.tsv](functions.tsv) has one row for each function; `executed` is 0 for the 175.

The method is that of [RE-005-i3907-codec-execution-census](../RE-005-i3907-codec-execution-census/README.md), and its code is
used unchanged: a function counts as run when a verifier interpreted at least one of its instructions from the unmodified
bytes of #115 and exited 0. [executed.tsv](executed.tsv) holds the executed runs for each verifier.

## Limits

- The list is that of the identity closure. 10 functions of the first version of this census have left transport since.
- One executed instruction is enough for a function to count. It does not mean that every branch was tested.
- 43 scripts were tried: those that use an interpreter and name an address of the list, or stand in a #3911 packet whose
  tables name one. 37 exited 0, and 21 of these ran a transport function. A script that this search missed could add functions.
- Six scripts did not exit 0 and are not counted; [not_counted.tsv](not_counted.tsv) gives the last line of each. Two need
  arguments. This packet did not look into the other four.
- The hook sees the interpreter classes of this repository. A run in another interpreter leaves no row.
- "Never run" says nothing about code equality: the bodies of all 238 are equal, see the identity closure.

## Reproduce

    p=research/work-items/RE-012-i3911-transport-execution-census
    python3 -B $p/verify.py
    python3 -B $p/verify.py --trace research/work-items/RE-012-i3911-rate-charge-replay/verify.py
