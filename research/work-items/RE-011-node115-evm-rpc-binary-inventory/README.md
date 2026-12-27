# RE-011 #3922: function list of evm-rpc, decided from the binary

- Component: `evm-rpc` (#3922). No gate changes, no window moves, and nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends. The binary is read as data and never run.
- Question: which functions make up evm-rpc, if the list is not taken from the registry, and what does the identity bar still miss for them?
- It replaces the count of the [earlier inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md) (194), whose set A is the registry.

## Result

Totals: [summary.json](summary.json) and [measure.json](measure.json). This table is of 2026-12-26.

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **168** | **296,701** |
| strong: a panic Location in `evm_rpc/`, or the derive text of a type of the component | 77 | 200,801 |
| probable: passes an RPC method or limiter name, closure of one RPC method, or instantiated by one function with own lines | 35 | 63,172 |
| weak: registered here, and nothing in the body shows an owner ([weak.tsv](weak.tsv)) | 56 | 32,728 |
| owned, raw-equal window | 165 | |
| **owned, no window** ([open.tsv](open.tsv)): `0x17480e0`, `0x2a07040`, `0x2a098b0` | **3** | **30,958** |

Raw-equal is not proof of operand content: most of these windows got the values of their relocation fields from the target.
Main has 192 windows under evm-rpc without a library tag. Until the 27 functions below move, the count by the registry is 195 (192 raw-equal).

## Rules

R1, R2, R3, R5a and R7 are the [ownership rules](../RE-001-node115-ownership-rules/rules.md). N, M and C apply where those are silent; all three are at most probable.

| Rule | A function belongs to evm-rpc if | Functions |
| --- | --- | ---: |
| R5a | all its first-party lines that stay at home are in `evm_rpc/` | 48 |
| R1 | it passes the derive text of `ParamsObject`, `JsonRpcError`, `JsonRpcResult`, `JsonRpcResponse` or `EvmRpcConfig` | 29 |
| N | it passes the name of an `eth_`, `net_` or `web3_` method, or of a field of the limiter configuration | 14 |
| M | it is a closure in a vtable, and every path up ends within a few nameless functions in one of the three functions that register RPC methods | 14 |
| C | it has one user, which has one user, up to a function with own lines, with at least two generic functions between: the type arguments of that code come from the origin | 7 |
| R7 | none of these; it stays as on main, weak | 56 |

`0x2a07040` and `0x2a098b0` have no name of their own. C decides them: the only way to them starts at the closures of `evm_rpc.rs:466` in the eth_estimateGas job `0x2b29f80` and the eth_call job `0x2b215d0`.
R1 to C do not read the registry: with an empty registry the same 112 functions come out (`inventory.py --check`).

**Owner moves that the ownership rules ask for** ([moves.tsv](moves.tsv)); none is made here: 26 drop glue bodies to `foundation/rust-core`, and `0x1740070` (typed file reader of base) to `foundation`.
The weak rows hold about 30 cancellation bodies of futures. If they are drop glue too, they would follow; the ownership tables have not examined them.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the owned functions again.

| Part | Count | Open |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 168 | 155 equal, 9 equal except for padding, 4 without a verdict (3 are the open functions) |
| `.rodata` addresses ([data.tsv](data.tsv)) | 310 | 37 in no registered data window, read by 17 functions |
| `.data.rel.ro` addresses | 194 | 17 in no registered data window, read by 28 functions |
| `.data` addresses | 6 | none |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 608 | 10 without a window, 2 with one that does not match |
| Functions only taken by address | 29 | none |
| Calls and jumps through a register or a table | 349 | no static target; not resolved |

Padding means that the four bytes at the end of an object file occur on one side only
([why](../RE-002-node115-unwind-comparison/README.md#four-extra-padding-bytes-mark-the-end-of-an-object-file)); the records themselves are equal. The addresses are in `measure.json`.

## Limits

- N, M and C are conventions. A name shows an RPC method, not the crate that holds the function.
- "In a data window" means that a registered comparison covers the address, not that each reference was compared.
- Owner, compare state and unwind verdicts are those of the checkout at the time of the run. Data windows are those of main.
- Correction: the first version of `data.tsv` named windows for 0x6420058 and 0x64768d8 that were only in uncommitted files of the checkout. They are open.
- 0x2a4c480, the eth_getCode read that 0x2a2c200 calls, got a window in [RE-011-i3922-code-read-1226](../RE-011-i3922-code-read-1226/README.md) after this list was made. It is registered
  under evm-rpc but is not one of the 168 functions here; the call table shows its window.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary once into `work/` (two minutes, 750 MB); [light.py](light.py) keeps the call graph in a small file.

    python3 -B research/work-items/RE-011-node115-evm-rpc-binary-inventory/rebuild.py
    python3 -B tools/run_tests.py --only tests/test_evm_rpc_binary_inventory_115.py

[scan.py](scan.py), [features.py](features.py), [light.py](light.py) and measure.py are those of the [action-dispatch list](../RE-010-node115-action-dispatch-binary-inventory/README.md). [offline.log](offline.log) is the output of the checks. Code: MIT.
