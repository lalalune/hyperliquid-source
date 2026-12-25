# RE-001 node #115: library operands linked from their symbols (foundation-alt, Dec 25)

Component `foundation`, #11362. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis only; nothing from the node is executed. No progress gate changes.

Question: many compiled `foundation` windows equal the node outside their operands. Which of those operands can be placed as a
linker does it, from the symbol the compiler wrote, without reading the operand in the node?

## Result

| | |
|---|---:|
| Windows | 1,493 |
| Bytes | 1,270,630 |
| Operands placed / wrong | 7,190 / 0 |
| Raw-equal bytes | 1,183,060 -> 1,210,732 (+27,672) |
| Windows that become raw-equal | 148 |

The windows are not registered here. This packet holds the linked bodies and their records; the rows in the registry still name the
earlier bodies until they are promoted.

## How a destination is found

1. **Symbol.** The compiler's symbol of the operand is in the records of the window, or in those of an earlier candidate of the same
   window (`prior_candidate`).
2. **Import.** If the symbol is an import of the node, the operand must reach the GOT slot with the `GLOB_DAT` relocation of that name.
   A direct call (`_Unwind_Resume`, 854 operands) must reach the PLT entry of that name: entry i + 1 for relocation i of `.rela.plt`.
3. **Library function.** Otherwise there must be exactly one matched library window named by that symbol, and its code without operands
   must occur once in the node. A direct call reaches its start. A GOT operand reaches the slot whose `RELATIVE` relocation holds that start.
4. A symbol with no slot, or more than one, is left out.

This differs from the earlier `foundation` waves, which infer a destination from other windows with similar code.

## Rules that leave operands out

Each rule follows from how the harnesses and records were made, not from the result. The first three were added after a trial run had wrong
destinations (44 of 6,733); the counts are of the final run.

* Names of the C allocator (`malloc` and others). The node allocates with jemalloc, so these harnesses had another allocator (42 in the trial).
* Library bodies that occur more than once in the node (14 symbols), or windows whose label only mentions the symbol.
* Operands whose recorded addend is not the distance to the end of the instruction in the compiled body (1; that packet writes addends as 0).
* Relaxed operands and other forms (57).
* The 5,000 windows of [RE-001-i3906-foundation-relocations-wave7](../RE-001-i3906-foundation-relocations-wave7/README.md), whose rows
  are not promoted yet. So neither packet replaces the other.

## What is checked

`verify.py` rebuilds every body from the prior operand bytes and requires the digest of the compiled body. It computes all destinations
from the dynamic relocations and the library table before it opens the code of the node, then compares. It also checks that each PLT entry used jumps through the slot of its import. `--self-test` moves each placed
destination by 8 bytes, changes a code byte of each window, shifts each window, and uses an unknown symbol and a C allocator name; all
10,178 are rejected. `--sources` also hashes the compiled bodies in their own packets.

## Limits

* Other operands of these windows stay as they were: 1,345 windows are not raw-equal yet. Most relocation records name no symbol,
  so this method cannot place them.
* The library names come from the matched library windows. Their own evidence is in their packets.
* Uniqueness of a library body is judged on decoded code with operands masked. That scan reads code of the node, but no operand.

## Reproduce

From the repository root, with pyelftools and capstone. The selection reads Git objects of commit `65e28450d7`.

```sh
p=research/work-items/RE-001-node115-alt-dec25-linked-library-fields
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --sources
python3 -B $p/select_fields.py && python3 -B $p/verify.py --write && git diff --exit-code -- $p; rm $p/candidates.json
python3 -m unittest tests/test_foundation_alt_dec25_linked_library_fields_115.py
```

`offline.log` holds the output of the second command.
