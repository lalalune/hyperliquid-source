# RE-001 #3921: function list of info-api, decided from the binary

- Component: `info-api` (#3921). No gate changes, no window moves, nothing is matched here.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  ELF virtual addresses, exclusive ends. The binary is read as data and never run.
- Question: which functions make up info-api if the list is not taken from the registry, and what is still missing for them?
- Registry state: main 57a5377a97 plus the row of 0x2b7c650 that a1b57a048d restored.

## Result

| | Functions | Bytes |
| --- | ---: | ---: |
| **Counted** | **637** | **548,570** |
| shown by the type `NodeInfoRequest` or by a line of info_server/src (strong) | 214 | 211,001 |
| by a published ruling (probable) | 1 | 3,172 |
| nothing in the body shows the owner (weak) | 422 | 334,397 |
| Registered under info-api on main, without a library tag | 666 | 397,489 |

Of the 637, 561 are raw-equal, 42 are equal outside relocation fields and 34 have no equal window. Many raw-equal windows got their relocation fields
from #115; by the project's decision they count as raw-equal, but they do not prove the operands.

The mapped inventory of RE-015 counted 735. [differences.tsv](differences.tsv) gives every difference with its reason: 105 windows are drop glue (rule R2), 60 carry
a library tag, 2 are vaults and 7 are undecided; 72 functions were not listed there.

**The list is not closed.** The 422 weak rows count only because main has them under info-api, or because every path up the call graph ends in info-api
([weak.tsv](weak.tsv), [open.tsv](open.tsv)). 38 functions stay undecided and are not counted (summary.json). Among them are
0x2667140, 0x296a390, 0x297b000 and 0x2b7d0a0: only info-api reaches them, but the first-party lines in them belong to other components and are inlined
in many places, so the [ownership rules](../RE-001-node115-ownership-rules/rules.md) give them to nobody.

Owner moves that follow from the rules are in [moves.tsv](moves.tsv): 105 windows to foundation/rust-core, 41 from foundation/vendored-crates and 1 from assets to info-api.
None is made here.

## The other parts of the evidence

| Part | Count | Result |
| --- | ---: | --- |
| Unwind records ([unwind.tsv](unwind.tsv)) | 637 | 589 equal, 13 differ in padding only, 35 without a verdict |
| `.rodata` addresses ([data.tsv](data.tsv)) | 602 | 521 in a registered data window, 81 not |
| `.data.rel.ro` addresses | 346 | 193 in a registered data window, 153 not |
| `.data` addresses | 9 | 5 in a registered data window, 4 not |
| Functions called or jumped to ([calls.tsv](calls.tsv)) | 1,197 | 795 raw-equal, 368 equal outside relocation fields, 34 without an equal window |
| Functions only taken by address | 10 | all matched |
| Imported functions | 5 | `_Unwind_Resume`, `bcmp`, `memcmp`, `memcpy`, `memmove` |
| Calls through a pointer | 553 | no static target; not resolved |

- Without an unwind verdict: the 34 unmatched functions and 0x229b520, whose packet records an equal unwind program that is not in the shared ledger.
- Padding means that the zero bytes at the end of an object file occur on one side only
  ([why](../RE-002-node115-unwind-comparison/README.md#four-extra-padding-bytes-mark-the-end-of-an-object-file)). [unwind.tsv](unwind.tsv) lists the 13.
- Six of the `.data.rel.ro` objects hold only pointers. The registry refuses such an object, because no byte outside relocation slots is left to compare.
  [tables.py](tables.py) compares five of them, vtables of `bytes` 1.11.1 (200 bytes, 25 slots), with compiled objects slot by slot: no difference. For slots whose function is only
  equal in a ThinLTO build it relies on the registered window at that address. The sixth, the table of the 55 request names at 0x6460d58, is only read: it was not rebuilt here.
  In data.tsv these six stay without a window.

**Requirements that fail:** a closed list, a match for every function, for every callee, and an equal window for every data address. No gate is requested.

## How a function is decided

[scan.py](scan.py), [features.py](features.py) and [bodykeys.py](bodykeys.py) are those of the [staking inventory](../RE-001-node115-staking-binary-inventory/README.md); they decode all 135,313
functions and do not read the registry. [inventory.py](inventory.py) looks at every function that shows info-api, is registered there, calls one of these without a window, or is reached
only from them. In this order: published rulings; the derive text of `NodeInfoRequest` (R1); lines of info_server/src that are not inlined elsewhere (R5a);
drop glue by its body (R2, [glue.py](glue.py)); lines of one other component; otherwise the owner on main stays (R7, weak).

Inferred, not observed: the reply enum carries types of every component, so being written by the reply writer 0x2f00c30 is not taken as proof of an owner. This applies the
rule for message carriers to it by analogy; the rules do not name it.

A function reached only through a register, without a name or line, would be missed. "In a data window" means that a registered comparison covers the address, not that the whole
source object is known.

## Reproduce

Python 3.12 with capstone; the first run decodes the binary into `work/staking-binary-inventory/`. For another registry state use `--write` first.

```
python3 research/work-items/RE-001-node115-info-api-binary-inventory/inventory.py --check
python3 research/work-items/RE-001-node115-info-api-binary-inventory/measure.py --check
python3 research/work-items/RE-001-node115-info-api-binary-inventory/tables.py --check
python3 research/work-items/RE-001-node115-info-api-binary-inventory/differences.py --check
python3 tools/run_tests.py --only tests/test_info_api_binary_inventory_115.py
```

[offline.log](offline.log) is the output of these checks with their corruption controls.
