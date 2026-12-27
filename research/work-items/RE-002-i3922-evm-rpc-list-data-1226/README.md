# RE-002 #3922: data objects of the functions in the evm-rpc list

- **Component**: `evm-rpc` (a data object has the owner of the code that reads it)
- **Target**: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.
- **Claim status**: observation. No function is matched here and no gate changes.

## Question

[RE-011-node115-evm-rpc-binary-inventory](../RE-011-node115-evm-rpc-binary-inventory/) lists 168 functions that belong to evm-rpc. They refer to
157 addresses in `.rodata` and `.data.rel.ro` that no data window covered. Which of these objects do the committed harnesses compile to the same bytes?

## Result

| | Addresses asked | Covered here | Left |
| --- | ---: | ---: | ---: |
| `.rodata` | 130 | 93 | 37 |
| `.data.rel.ro` | 27 | 6 | 21 |

74 objects with 1,946 bytes are registered: 23 jump tables (952 bytes), 34 texts found by reference, 3 slices, 9 constants, 3 vtables and 2 pointer tables.
72 belong to evm-rpc and two to foundation, one of them to a crate. [records.json](records.json) names for each object its build and the instruction that reads it.

## Method

1. [builds.tsv](builds.tsv) names the build commands. Each is the build of the packet that owns the harness, for `x86_64-unknown-linux-gnu` with rustc 1.95.0 on a
   macOS host. C parts of dependencies were left out and nothing was linked. Column 3 names crates that were not in the offline cache and the versions used instead.
   `router.patch` is the one of [RE-002-i11364-unwind-sweep-evm-rpc-1226](../RE-002-i11364-unwind-sweep-evm-rpc-1226/).
2. [capture.py](capture.py) pairs compiled functions with the node and keeps each data object whose compiled bytes equal the node's.
3. [register.py](register.py) applies the four rules of [RE-002-node115-data-objects-rerun](../RE-002-node115-data-objects-rerun/) and keeps an object only if a function of
   the list reads it. Pointer slots are zero in the object; their addends come from the node's relocation table and are recorded as such.
   Jump-table cells are placed at the address of the paired function.

## What is left

[left.tsv](left.tsv) has the 58 addresses and their readers.

- 25 are read only by `0x17480e0`, `0x2a07040` and `0x2a098b0`, which have no matching source.
- 14 are read by `0x2d...` polls and the method router `0x2e375a0`. Their harnesses need the crate `jsonrpsee`, which is not in the offline cache.
- 9 are source locations (`0x6409170`, `0x6430508`, `0x64438e0`, `0x64438f8`, `0x6452f98`), vtables (`0x6430520`, `0x64411d8`, `0x64534b0`) and one table (`0x640e8c8`).
  The harnesses of their readers have another path in the location, or a stand-in type behind the vtable.
- 4 belong to `0x1f82690`; its harness needs `jsonrpsee` too.
- 6 belong to `0x174c750`, `0x232df90`, `0x232dff0` and `0x2a24880`. No build of their source here gives a body equal to #115.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log). Seven kinds of changed input are refused.
- Runtime logs: [offline.log](offline.log). Static comparison only.

```sh
python3 -B research/work-items/RE-002-i3922-evm-rpc-list-data-1226/verify.py
python3 -B tools/run_tests.py --only tests/test_evm_rpc_list_data_1226_115.py
```

Limits: equal bytes do not prove the original source text. Code: MIT.
