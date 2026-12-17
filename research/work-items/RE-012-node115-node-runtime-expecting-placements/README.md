# RE-012: Can node-runtime `expecting` literals be placed without reading the thunks?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with one stated inference (last step below)
- Addresses are ELF VAs. Static analysis only; the binary is never executed.

## Why a label is not enough

All 46 registered 25-byte `node-runtime` thunks have the same instructions and
differ only in one literal length and one `.rodata` displacement. The first
censuses named them by following that displacement: the
[debug wave 1 packet](../RE-001-node115-first-party-debug-wave1-census/README.md)
states that each window "loads its authentic RIP-relative `.rodata` type/expecting
string". Placing a literal from such a label only returns the displacement it
was read from, even when the literal is unique.

## Independent route

`rebuild.py` names the type from different code and data:

1. `.rela.dyn` gives every `dyn Expected` vtable whose `+24` slot is the thunk.
   The header must be null drop, size 0, alignment 1.
2. A scan of all `.text` for RIP-relative REX.W `lea` candidates finds the sites
   that load those vtables. FDE extents give the containing functions.
3. Those functions also load a separate relocated `&str`,
   `<type> with N elements`. Names whose length differs from the immediate in
   the compiled body are dropped. Exactly one name must remain.
4. The whole description must occur once in `.rodata`, excluding the
   ` with N elements` copies and `tuple ` suffix matches.

Every prediction is complete before the script reads a thunk byte. The
inference is in step 3: a function using the vtable is taken to describe the
same type in its element-count message.

## Result

| | Thunks | Raw-equal bytes |
| --- | ---: | ---: |
| Candidates | 46 | |
| Placed, all equal to the target | 26 | 546 to 650 of 650 |
| Contradicted predictions | 0 | |
| Left masked | 20 | unchanged |

The 26 names also agree with the labels already in the registry.

Left masked:

- 18 have no usable element-count name among their callers. This includes all of
  `PriorityRate`, `PriorityGasPaid`, `NodeMetadata` and `NodeIpParseError`.
- Two `struct Hardfork` thunks (`0x2773f70`, `0x42297f0`) are named, but the
  description has nine whole matches in `.rodata`.

This closes 26 relocation fields (104 bytes). It adds no new code coverage,
recovers no field layout or decoding behavior, and does not support the
`identity` gate.

## Controls

- 312 placements at another type's literal and 125 at a partial literal were
  all rejected.
- Swapping the vtable entries of two types with equal-length descriptions
  (`0x292cb50`, `0x2c7d270`) makes both predictions wrong.
- A changed compiled length produces no prediction.

## Overlap

The [unique-literal](../RE-012-i3927-node-runtime-expecting-refs/README.md) and
[peer](../RE-012-i3927-node-runtime-peer-relocations/README.md) packets landed
minutes before this one and place the same 26 thunks and more. All 26 bodies
agree. This packet therefore registers nothing and claims no added raw-equal
bytes; it is a separate check on the type names those packets take from labels.
It does not recompile the compiler bodies.

## Reproduce

Python 3 standard library only:

```sh
python3 -B research/work-items/RE-012-node115-node-runtime-expecting-placements/rebuild.py --check
python3 -B -m unittest -v tests.test_node_runtime_expecting_placements_115
```

Next question: can the 18 unnamed thunks be tied to a named copy by matching
their callers across codegen units?
