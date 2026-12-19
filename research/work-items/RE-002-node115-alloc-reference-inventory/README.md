# RE-002: caller- and data-backed inventory of the rust-alloc work list (node 115)

- Component: rust-alloc dependency code. Issue: #11390 (part of #3929). Lead task: function inventory for the identity gate.
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, read as
  data and never executed.
- Claim status: inventory only. No window is registered, moved or retagged; no gate changes.
- Inputs: [list.tsv](list.tsv), the 1,793 functions (1,733,207 B) of the lead work list with their shape hash, copied
  from the swarm allocation file; ELF sections through `tools/elf_index.py`, unwind ranges through
  `tools/fde_extents.py`; Capstone.

## Question

Is every function on the rust-alloc work list a real function of the node, and what in the node refers to it? A
denominator for `total_function_windows` needs functions that the binary itself backs, not only address proximity.

## Method ([inventory.py](inventory.py))

1. Each function is checked against the unwind ranges of `.eh_frame` (one complete FDE, same start and end).
2. Code references: every `e8 rel32` (call), `e9 rel32` (jmp) and RIP-relative `lea` (`48/4c 8d`, mod 0, rm 5) in
   `.text` whose destination is a listed start. A byte hit counts only if it lies in an unwind range and Capstone,
   decoding that range from its start, finds an instruction of that kind at that address. Self references are dropped.
3. GOT: `R_X86_64_RELATIVE` slots in `.got` whose addend is a listed start, and the RIP-relative `call`, `jmp`
   or `mov` that read such a slot (same instruction check).
4. Data: `R_X86_64_RELATIVE` relocations outside `.got` whose addend is a listed start (vtables, function tables).

Class order: called, tail-jumped, got-only, address-in-code, data-only, unreferenced (first that applies).

## Observations ([summary.json](summary.json), [inventory.tsv](inventory.tsv), [offline.log](offline.log))

- 1,793 of 1,793 functions are one complete FDE.
- 4,995 byte hits to listed starts; 0 outside unwind ranges and 0 not at a decoded instruction of the
  expected kind. objdump agrees on two sampled edges (call 0x2384ba7 -> 0x2322f80, jmp 0x29e4f29 -> 0x2472b70).

| Class | Functions | Bytes |
| --- | ---: | ---: |
| called | 1,732 | 1,706,452 |
| got-only (called through a GOT slot) | 50 | 23,746 |
| tail-jumped | 4 | 858 |
| data-only (referenced from `.data.rel.ro` only) | 7 | 2,151 |

No listed function is unreferenced. 10 functions have data references (31 relocations, all in `.data.rel.ro`).
The data-only ones are vtable-style entries: 0x4750a00 (9 B, next to `String as fmt::Write::write_fmt`) is named by 9
relocations; 0x141b7c0 and 0x141bc20 share a shape and are named 5 and 3 times; 0x141b8a0 (252 B) once; 0x16bfbb0, 0x2f1ec20 and 0x5bd7af0 share
one shape (498 B), one relocation each.
1,217 functions have exactly one referencing function. inventory.tsv names the lowest-addressed referencing function
(`first_holder`) for every row; that caller is the harness context a rebuild needs.

## Inferences

- The 1,793 listed functions are a binary-backed denominator for the work list: each is a complete unwind range
  that code or data in the node refers to. This says nothing about ownership; allocation by address remains a lead.
- Data-only functions are reached only through a vtable, so a rebuild needs the trait object (`dyn`) in the harness,
  not a direct call.

## Unknowns

- Register-indirect calls are not resolved, so a function could have more users than counted.
- The list is the allocation of 2026-12-17; functions compared since then stay in it (see `part-todo.py` for status).

## Reproduce

```
python3 research/work-items/RE-002-node115-alloc-reference-inventory/inventory.py
python3 tools/run_tests.py --only tests/test_alloc_reference_inventory_115.py
```
