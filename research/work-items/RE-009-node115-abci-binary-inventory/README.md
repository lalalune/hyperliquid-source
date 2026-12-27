# RE-009 #3923: function list of abci, decided from the binary

- Component: `abci` (part of #3923). No gate changes, no window moves, and nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends. The binary is read as data and never run.
- Question: which functions make up abci, if the list is not taken from the registry, and what does the identity bar still miss for them?
- It replaces the count of the [earlier inventory](../RE-009-node115-abci-function-inventory/README.md) (2,410), whose sets start from the registry.

## Result

The totals are in [summary.json](summary.json) and [measure.json](measure.json); this table is of 2026-12-26.

| | Functions | Bytes |
| --- | ---: | ---: |
| **Owned** | **2,080** | **1,122,995** |
| strong: an own line in `l1/src/abci/`, or the derive text or whole key set of an abci type | 159 | 343,846 |
| probable: the tree of the state root | 1,582 | 493,983 |
| weak: registered here, and nothing in the body shows an owner ([weak.tsv](weak.tsv)) | 339 | 285,166 |
| owned, raw-equal window | 2,055 | |
| owned, equal outside relocation fields | 22 | |
| **owned, no window (2) or one that does not match (`0x452aab0`)** ([open.tsv](open.tsv)) | **3** | |
| undecided and not counted ([undecided.tsv](undecided.tsv)) | 9 | 87,063 |

Raw-equal is not proof of operand content: many of these windows got the values of their relocation fields from the target.

**Correction.** The first version of this packet (`a7db18c856`) was measured in a checkout that also held evidence nobody had committed: data windows of the packets named `agy-…-closure`.
So 11 of its data rows rested on files that are not on main. The tables now come from a clean tree of `origin/main` at `9fcde3dbc9`. Which functions the rules give to the component did not depend on it.

## Rules

The [ownership rules](../RE-001-node115-ownership-rules/rules.md) come first: a strong or probable answer for another component, an own line (R5a), a type or its key set (R1, [keys.tsv](keys.tsv)).
`QuorumStatus` and `MakeQuorumState` decide nothing here: the evidence on their owner is not settled.

Most of abci holds no line, type or text. It is the code that turns `Exchange` into the tree whose BLAKE3 digest is the state root, and the binary shows its extent as data:

| Rule | A function belongs to abci if | Functions |
| --- | --- | ---: |
| A1 | it is one of the two launchers (`0x2b7f5b0`, `0x54423c0`), which put the fields of `Exchange` into arrays of trait objects, or one of the three hashers that call them | 5 |
| A2 | it stands in word 3 (visitor) or word 4 (constructor) of a vtable of that trait. A vtable counts if a launcher or a function of the tree forms its address; it has drop glue or 0, a size, an alignment and two functions | 1,427 |
| A3 | the tree calls it and it forms vtables of the trait or has the code of a method; or only the tree calls it and it calls methods or helpers of the tree, or calls through these vtables | 150 |

From the two launchers, data alone leads to 1,088 vtables. With the visitors that the compiler called directly there are 1,490. No function outside the tree calls a method or forms a vtable that holds one.
A1 to A3 are *probable*: they show what the code does, not the type of its receiver. A visitor whose receiver type is proved goes to the owner of that type (R4). The rules did that for staking and assets already.
Callers alone decide nothing (R6), so the six leaf writers that only the tree calls stay weak.

With an empty registry the same 1,741 functions come out (`inventory.py --check`).

**Undecided:** nine functions without a window. `0x5486720` and `0x54897e0` run a block; `0x5601e50` and `0x5605ee0` hold the lines `end_block.rs:194` and `hyper_evm.rs:182`;
`0x2ae41e0` and `0x2cde430` hold lines of node and abci; the other three show nothing. If they are counted, the list has 2,089 functions.

**Owner moves that the rules ask for** ([moves.tsv](moves.tsv)); none is made here:

- In, 28: readers of `HashHardQuorum`, `HardforkHashTracker`, `AbciStateDe`, `LtHash` and `LtHashes` that main has under vendored-crates (18), evm (6), foundation (2) and consensus (2).
- Out, 307 (67,133 B): all are answers of the ownership rules: 218 to vendored-crates (one-key writers and `0x475b9e0`), 46 to foundation, 38 drop glue bodies, 5 to l1-shared. The 35 bodies of staking and assets have moved.

## The other parts of the identity bar

[measure.py](measure.py) finds every branch and every rip-relative operand of the owned functions again.

| Part | Count | Open |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 2,080 | 2,034 equal, 39 equal except for padding, 7 without a verdict: the three open functions, `0x5575680`, `0x5575f60`, `0x5a04e40`, `0x5a06600` |
| `.rodata` addresses ([data.tsv](data.tsv)) | 1,005 | 193 in no registered data window |
| `.data.rel.ro` addresses | 1,765 | 22 |
| `.data` addresses | 11 | 1 |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 2,168 | 25 without a window, and the window of `0x452aab0` does not match |
| Functions only taken by address | 51 | none |
| Calls and jumps through a register or a table | 1,476 | no static target; not resolved |

Padding means that the four bytes at the end of an object file occur on one side only
([why](../RE-002-node115-unwind-comparison/README.md#four-extra-padding-bytes-mark-the-end-of-an-object-file)); the records themselves are equal. The addresses are in `measure.json`.

## Limits

- The 339 weak functions stay as on main and prove nothing. Many write a field of `Exchange` or `Locus`, whose types belong to other components.
- 458 registered bodies with a library tag are not counted.
- A3 rests in part on the call graph. A pointer that is computed at run time is not in it.
- "In a data window" means that a registered comparison covers the address, not that each reference was compared.
- Owner, compare state and data windows are those of the checkout at the time of the run, so run it in a clean tree of main.

## Reproduce

Python 3.12 with capstone. The first run decodes the binary once into `work/` (two minutes, 750 MB); later runs stay below 750 MB.

    python3 -B research/work-items/RE-009-node115-abci-binary-inventory/rebuild.py
    python3 -B tools/run_tests.py --only tests/test_abci_binary_inventory_115.py

The scripts follow those of the [action-dispatch list](../RE-010-node115-action-dispatch-binary-inventory/README.md). [offline.log](offline.log) is the output of the checks. Code: MIT.
