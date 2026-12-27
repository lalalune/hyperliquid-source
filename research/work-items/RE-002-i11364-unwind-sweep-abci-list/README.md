# RE-002 #11364: unwind records of the abci and action-dispatch lists

- Components: `abci` (#3923) and `action-dispatch` (#3924). No gate changes, no owner moves and no function is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and never run.
- Question: the [abci list](../RE-009-node115-abci-binary-inventory/README.md) counted 176 functions and the
  [action-dispatch list](../RE-010-node115-action-dispatch-binary-inventory/README.md) 30 (wrong, see below) for which no shared ledger held an unwind verdict.
  Do the objects that matched their code also have the node's frame program, common record and exception table?

## Result

| List | Without a verdict | Equal here | Equal but for end padding | Left |
| --- | ---: | ---: | ---: | --- |
| abci | 176 | 144 | 27 | 5: no equal code exists yet |
| action-dispatch | 30 (too few) | 3 | 0 | 125 on main |

**Correction.** The 30 of action-dispatch was measured with uncommitted verdicts of another packet in the checkout. On main at `9fcde3dbc9`, with the three
verdicts of this packet, 125 of its functions have none; 118 of them have a window and were not compared here.

Of abci, each function that had a matched window when this was measured has a verdict. The rest was `0x2d23610`, `0x2d25620`, `0x452aab0`, `0x5a04e40`, `0x5a06600`.
A record can only be compared after the code is equal.

*Padding* means four zero bytes (`DW_CFA_nop`) after the frame program. An assembler rounds the last record of an object; the linker's output does
not keep them. All other fields of the 27 records are equal.

**One source needed a change.** For the state-root hasher of the exchange (`0x269a1b0`, `0x4e34320`, `0x4e34ce0`) the packet
[storage-exchange-abci-hash-wave3](../RE-009-i3910-storage-exchange-abci-hash-wave3) gives equal code, but another call-site table: its result holds a
`Vec<(String, String)>`, whose drop cannot unwind. In the node the drop at `0x26b34f0` walks rows of 48 bytes and calls a row drop (`0x2312020`) inside
a landing-pad range, so that drop can unwind. With a row type that has its own drop
([abci_hash_base_crate.rs](abci_hash_base_crate.rs)) the code stays equal and the table is equal too.
The registered source of that window should take this change; this packet does not edit it.

## Method

[recipes.tsv](recipes.tsv) runs the own build of each packet that the windows come from, with its own sources and options. [capture.py](capture.py)
keeps the relocatable objects, and [verify.py](verify.py) takes a record only from a function with the node's code: the same size, equal bytes
outside the relocation fields and at least eight such bytes. `0x2330440` is a jump of five bytes; there the symbol of its packet decides.
[compiled.jsonl](compiled.jsonl) holds the compiled FDE, CIE and exception table with their relocations, so that every verdict can be computed
again without a build.

What differs from a build on Linux, where the packets were written:

- The builds ran on macOS for x86-64 Linux. [host/](host) adds the target, replaces the linker by one that does nothing, and stands in for GNU
  `sed` and `patch`. Tests of the packets and their final checks were not run; some recipes end with an error after their objects are written.
- Five crates of the lock files were not on the machine and nothing was fetched. A near version stood in ([crates.tsv](crates.tsv)): cc 1.14.0 for
  1.2.30 and 1.15.0 (used by build scripts only), libc 0.2.191 for 0.2.192, cfg-if 1.0.5 for 1.0.0, smallvec 1.16.6 for 1.16.7.
  The code of the 174 functions is equal to the node all the same.
- Two harnesses had no usable lock file for an offline build; a copy in `work/` got a new one.

Limits: an equal record does not prove the source text, and it says nothing about the callees or the data that a function refers to.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log); 174 rows follow from the kept records, and 290 changed records are refused.
- Runtime logs: [offline.log](offline.log). Static comparison only. No node code and no harness program was run.

```
python3 -B research/work-items/RE-002-i11364-unwind-sweep-abci-list/verify.py
python3 tools/run_tests.py --only tests/test_unwind_sweep_abci_list_115.py
```

New records need the builds: `capture.py`, then `verify.py --extract` and `verify.py --write`.
