# RE-002 #3929 · Rebuild 140 option, array and field root visitors

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI state roots and RR-04, base `aa01aaf93`. The
[constructor packet](../RE-002-node115-elf-root-constructors/README.md)
lists 878 visitors with their receiver sizes. Which of the short ones hash
an optional value, a fixed array or plain fields, and how is an absent
value told apart from a present one?

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](shapes.rs) has one body per shape and
60 types. [Replay](replay.py) compares each type with every visitor of the
same receiver layout, length and child count. It matches 140 complete FDEs,
21,342 bytes. Differences lie only in 2,688 bytes of relocation fields, and
18,730 bytes are equal before placement. Each visitor fits one type.

| Shape | Children | Large payload | Small payload |
| --- | --- | ---: | ---: |
| `Option<T>` | item, presence | 66 | 25 |
| `[T; 2]` | items, length | 11 | 0 |
| One field | field | 20 | 0 |
| Two fields | one each, in memory order | 1 | 15 |
| Two fields | one each, higher offset first | 0 | 2 |

An option hashes its item followed by the u64 1, or no item and the u64 0.
The first child of an absent value therefore stays empty. An array hashes
its items and then its length, as a vector does.

Every relocated operand is resolved and checked:

* The constants are u64 words in `.rodata`, reached directly or through a
  static one-item list. Their values equal the compiled ones.
* Where the visitor builds an item list, item vtables are RELRO descriptors
  whose size and alignment words equal those of the compiled vtables.
* The u64 leaf is at 0x14199b0 and 0x14196d0. Other called leaves only have
  to be FDEs, reached through the GOT or directly as the model says.
* Helper and slot-drop calls reach the functions matched by the
  [helper packet](../RE-002-node115-elf-root-groups/README.md).

The option types fix where the target keeps the absent value: a 1-, 4- or
8-byte tag, or an unused value of a bool, a small enum, a nonzero integer
at offset 0 or 64, or a vector capacity. One value needs an enum with 20
variants beside its vector.

Receiver sizes come from the descriptors. The item type names only an
encoding and a size, so a nonzero u64 may be any non-null pointer. In
visitors that call leaves directly, the code does not state the leaf sizes.
There the split of a receiver into fields follows from the second offset
and the receiver size, which makes one field in three visitors zero-sized.
Type names, leaf contents and payload types are stand-ins or open. The
stand-in u64 constructor has no visible body, because the small-payload
matches need its result slot to escape. Landing pads are compared as code,
the LSDAs are not.

[Records](records.json) list resolved VAs per FDE in field order, and the
type, receiver layout, body and relocations per model. Offsets in
[bodies.bin](bodies.bin) are cumulative body lengths. All addresses are
ELF VAs. No captured code was run. Larger structs and enums remain open, as
do the five-byte forwarding jumps. No gate change.

Test results: [Offline tests](offline.log) cover wrong leaf sizes,
alignments and constants for every match, and each unmasked byte and shifted
operand of one body per shape and payload. Synthetic Rust tests check the
child order, presence words, early exit and child-count refusal.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-root-shapes
for d in work/shapes-{a,b}; do bash "$p/build.sh" "$d"; done
work/shapes-a/shapes-test
python3 -B "$p/replay.py" work/shapes-{a,b}
python3 -B -m unittest -v tests/test_elf_root_shapes_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
