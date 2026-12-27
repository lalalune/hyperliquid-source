# RE-002 #11364 / #3922: unwind records of 54 evm-rpc windows

- Components: `evm-rpc` (#3922) and the unwind records (#11364). No byte window, data window or gate changes.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- Question: are the call frame records and exception tables of the 55 compared evm-rpc windows without an unwind result equal to #115?

## Result

| Verdict | Windows | FDE bytes | LSDA bytes |
| --- | ---: | ---: | ---: |
| equal | 49 | 3,816 | 4,026 |
| equal except for padding: `0x17080e0` `0x174c930` `0x2a53630` `0x2d04540` `0x2d058b0` | 5 | 520 | 560 |
| not compared: `0x2d087e0` | 1 | | |

[results.tsv](results.tsv) has one row for each window, [records.jsonl](records.jsonl) the compiled records, [wanted.txt](wanted.txt) the 55 addresses.
Padding means that four `DW_CFA_nop` bytes occur on one side only, because the function is the last one of its object file there
([explanation](../RE-002-node115-unwind-comparison/README.md#four-extra-padding-bytes-mark-the-end-of-an-object-file)).

**The error converter can unwind.** The [block view and transaction polls](../RE-011-i3922-store-projections/README.md) `0x2a0b330` and `0x2a0c920` matched as code,
but one row of each exception table was too short: it left out the call of `0x1705060`. The model of that converter could not panic. The real one formats text.
With a converter that formats ([projections.patch](projections.patch), one line) both code bodies stay the same and both tables are equal.

**Open: `0x2d087e0`.** Its [harness](../RE-011-i3922-call-request-poll/) needs the crate `jsonrpsee`, which is not in the offline cache used here. `0x2e38640` was
built with jsonrpsee-core 0.26.1 instead of 0.26.2 ([router.patch](router.patch)); its body is still the one of #115.

## Method

[builds.tsv](builds.tsv) names the command for each build; each is the build of the packet that owns the code. A compiled function counts for a window only if it has the
same length and equals #115 outside its relocation fields; [verify.py](verify.py) then compares FDE, CIE, personality and LSDA with `tools/unwind_compare_115.py`.

- Compiler: rustc 1.95.0 (59807616e), target `x86_64-unknown-linux-gnu`, on a macOS host. C parts of dependencies were left out and nothing was linked; only the objects of rustc are read.
- Some locked crates were not in the offline cache. Column 3 of builds.tsv names the versions used instead. The scripts of these packets then report a drift of their own object digests,
  which does not matter here: the comparison is with #115.

## Reproduce

    python3 -B research/work-items/RE-002-i11364-unwind-sweep-evm-rpc-1226/verify.py                 # recheck and 8 controls, no compiler
    python3 -B research/work-items/RE-002-i11364-unwind-sweep-evm-rpc-1226/verify.py --objects DIR   # DIR/<key>/*.o from the builds
    python3 -B tools/run_tests.py --only tests/test_unwind_sweep_evm_rpc_1226_115.py

[offline.log](offline.log) is the output of the first command. Code: MIT.
