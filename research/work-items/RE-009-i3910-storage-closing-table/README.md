# RE-009 #3910 · What is still open for the storage identity gate

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data and
never run. Addresses are ELF virtual addresses.

Question: which kinds of evidence does the storage component have for every function, and what is missing by address?
This packet adds no match and changes no gate. The identity gate stays open.

## Result

`verify.py` decodes every registered first-party storage function, resolves each branch and RIP-relative operand, and
looks it up in the registry of code windows, data windows and unwind ledgers.

| Evidence | State | Count | Where |
|---|---|---|---|
| Function list | done, with a limit; **owners open** | 145 functions, 115,773 B | [function inventory](../RE-009-i3910-storage-function-inventory/README.md) |
| Windows compared | done | 145 of 145 | byte-window registry |
| Relocation fields against compiled code | **open** | 138 of 145 functions have a harness record; 70 of them have no differing field, 68 have 275 | [reference check](../RE-009-i3910-storage-reference-check/README.md) |
| Branch and call targets | **1 open** | 2,251 operands name a registered function, 1 does not; 113 import slots, 175 `_Unwind_Resume` stub calls | `functions` in [open.json](open.json) |
| `.rodata` | done | 267 of 267 operands in a registered data window | data-window registry |
| `.data.rel.ro` | **4 open** | 282 of 291 operands in a registered data window | `data` in open.json |
| Writable statics | not comparable | 154 operands, only the section is known | |
| Unwind and exception records | done | 145 of 145 equal | `tools/unwind_registry.py` |
| Behaviour | done for the behaviour gate | 137 vectors for 16 functions, RocksDB mocked | [behaviour emulation](../RE-009-node115-storage-behavior-emulation/README.md) |

The limit of the function list: it starts from registered functions, their callers and their callees. A storage function
that only a function pointer reaches, and that has no `db/src` source position, would not be in it.
One such gap was found from the other side: 0x23702c0 (273 B) had no window and is storage code of the library, see
[storage-shard-dirs](../RE-009-i3910-storage-shard-dirs/README.md). It is not in the 145.

### Open items

- **Function 0x5bde030** (1,346 B), called by 0x3916520. Its source positions are in the vendored
  revm-bytecode and bitvec crates, so it is dependency code without a window.
- **Data 0x6408c50, 0x6479df0, 0x64b1038**: tables of pointers to names. The file has only zeros there and the pointers
  are in `.rela.dyn`; [small-data-items](../RE-009-i3910-small-data-items/README.md) checks all 61 and explains why they
  have no window. **0x648c7d0**: a table of five pointers that 0x38dc850 and 0x3916360 read.
- **7 functions without a harness record**: 0x232e7d0, 0x38c2e00, 0x3c29090, 0x3c29210, 0x3c29370, 0x3d4c310, 0x3d4c440.
  The registry counts them as equal, but nothing here shows that the compiled operands name the same things. Their
  harnesses need crates that are not on the build machine.
- **68 functions with differing fields**: 245 stand-ins, 18 source positions of a harness file, 12 calls whose callee
  differs in a callee of its own. 0x1968f20 has 27 of them, the six shard routers 30.

- **Owners.** Being registered to storage is not a proof of the owner. A scan of all calls and address operands of #115
  for 13 functions without a `db/src` source position gives:

| Functions | Users in #115 |
|---|---|
| 0x22b6070, 0x22b6220 (snapshot conversions) | info-api only: 0x22b6490, 0x22b7d50 and 0x22b6cd0, 0x22b7510 |
| 0x22f9a90, 0x22fa360, 0x24a9b70, 0x24aa210, 0x2480b30, 0x24832e0 (snapshot drops) | no storage function; info-api, foundation, library code |
| 0x230af10 (snapshot node drop) | 14 storage functions, itself among them, and 57 others |
| 0x15024a0, 0x1505a50, 0x1535fd0 (file helpers) | storage and at least two other components |
| 0x15028f0 | 0x44681e0 only, a storage function |

  The [inventory of owners](../RE-009-i3910-storage-inventory-owners/README.md) has the snapshot functions as leads,
  0x1535fd0 as library code and the other three helpers as undecided. Users alone do not decide an owner, so none is moved here.
  If one is, the counts above change.

## Reproduce

```sh
python3 -B research/work-items/RE-009-i3910-storage-closing-table/verify.py
```

It fails when something is open that open.json does not list; items that get closed are fine. Three controls remove one
item from the record and expect it to be reported. [table.json](table.json) has the counts of the day, on the registry
of main `53da82f129`; the test does not compare them, because the registry grows. [offline.log](offline.log) has the run.
