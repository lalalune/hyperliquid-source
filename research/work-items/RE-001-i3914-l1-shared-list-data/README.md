# RE-001 · #3914 · Data objects and unwind records of the functions in the l1-shared list

- **Component ID**: `l1-shared` (data objects have the owner of the code that reads them)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc 1.95.0 for x86-64 Linux on a macOS host, crates from the local cargo cache only
- **Claim status**: observation. No gate change, no function is matched here. The node is parsed, never executed.

## Question

[RE-001-node115-l1-shared-binary-inventory](../RE-001-node115-l1-shared-binary-inventory/) lists the functions that belong to
l1-shared. Which of the unwind records and data objects that had no evidence do the harnesses already committed give?

## Result

| | Asked | Equal here | Left |
| --- | ---: | ---: | ---: |
| Unwind records of matched functions without a verdict ([unwind/results.tsv](unwind/results.tsv)) | 23 | 22 | 1 |
| Data objects that the listed functions read ([records.json](records.json)) | 46 addresses | 21 objects, 895 bytes, for 24 addresses | 22 addresses |

Two frame records (160 bytes) had no data window and get one. The bytes of the others are already in windows of other packets.
Some of those windows are predicted from the node's own machine code, which says nothing about a compiled record. That is why
all 22 records are kept here as compiled ([unwind/compiled.jsonl](unwind/compiled.jsonl)) and compared again.

## Method

1. [recipes.py](recipes.py) runs the builds of [recipes.tsv](recipes.tsv): the harnesses of the packets that matched the code,
   with their own options, for the target `x86_64-unknown-linux-gnu`. No harness was written for the data.
   The allocator's C library cannot be built on this host. Its archive is empty, and no object of it is used.
2. [register.py](register.py) applies the four rules of [RE-002-node115-data-objects-rerun](../RE-002-node115-data-objects-rerun/)
   and keeps an object only if a function of the list reads it. Pointer slots are zero in the object; their addends come
   from the node's relocation table and are recorded as such.
3. [unwind/register.py](unwind/register.py) finds the compiled function by its code and record hash, computes the link fields
   from addresses and requires the result to equal the node. Link fields are not compiled content.
4. LLVM pads the last frame record of an object to eight bytes and the others to four. The `l1l-tail-*` builds add functions
   from [tails](tails/) behind the matched one in a scratch copy of the harness. The matched code must still be equal.

## What is left

- **Unwind**: `0x40b9cd0` (11,895 bytes). Its harness replays inlining decisions by symbol name. On this host the function
  comes out with 11,642 to 11,707 bytes, so there is no equal body to take a record from.
- **`.data.rel.ro`**: tables that begin with a null pointer, a size and an alignment. No build gave one that passes the rules.
- **`.rodata`**: constants of functions that have no source yet, and five field names and a pointer table read by `0x40b9cd0`.

## Evidence

- Change types: non-ui
- Test results and proof: [offline.log](offline.log). Changed inputs are refused: seven kinds for the data objects, 38 altered
  unwind records.
- Runtime logs: [offline.log](offline.log). Static comparison only. No harness program and no node code was run.

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-list-data/verify.py
python3 -B research/work-items/RE-001-i3914-l1-shared-list-data/unwind/register.py --check
python3 -B research/work-items/RE-001-i3914-l1-shared-list-data/unwind/register.py --self-test
python3 -B tools/run_tests.py --only tests/test_l1_shared_list_data_115.py
```

A new selection needs the builds: `recipes.py`, then `register.py` and `unwind/register.py --extract` and `--write`.
Limits: equal bytes do not prove the original source text. The agents build uses [shim.sh](shim.sh) for GNU forms of `sed`.
