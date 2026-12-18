# RE-001 #3906 · What distinguishes two tagged keys and a word key?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 32eda42c3e. Static analysis. No gate change.

## Evidence

ELF virtual addresses with exclusive ends from complete FDEs. The two
comparison columns count equal bytes before placement and outside the
compiler relocations. Each constructor has five direct caller witnesses
in [census.json](census.json), with bindings, unwind bytes and digests.

| Constructor | End | Row bytes | Raw | Outside fields | Insertion sort | Raw sort bytes |
|---|---|---:|---:|---:|---|---:|
| 0x3cbae00 | 0x3cbafbb | 56 | 413/443 | 411/411 | 0x436d300 | 596/596 |
| 0x3cb81c0 | 0x3cb839e | 72 | 431/478 | 426/426 | 0x43716a0 | 638/638 |
| 0x3cb67f0 | 0x3cb69c8 | 40 | 433/472 | 428/428 | 0x43721f0 | 191/191 |

The loops at 0x3cbaeb9 and 0x3cb8279 compare byte zero across rows.
When the tags agree, tag 1 requires equality of the word at offset 8.
Both paths require equality of the byte at offset 1. At 0x436d450 the
short sort distinguishes the tag, then at 0x436d45b and 0x436d462
compares the word and secondary byte. The other variant uses a byte
subtraction and comparison with 0xff at 0x436d524 and 0x436d529.

At 0x3cb683c the 40-byte row scan compares only the leading word.
The duplicate path loads a deallocator through 0x64df4a0 at 0x3cb6865.
It skips the high-bit sentinel and zero at 0x3cb687d and 0x3cb6882.
It multiplies the capacity by 24 and calls through rbx at 0x3cb6895.
This fits a value containing an optional vector of 24-byte elements.

## Implementation and comparison

The locked [SmallMap probe](../RE-002-node115-elf-json-small-map/README.md)
uses the same fixed adjacent-row scan as the
[bulk constructors](../RE-001-map-bulk-drop-3cb2d50/README.md) in a
temporary copy. [models.rs](models.rs) checks the strides. [tag.rs](tag.rs)
models a boolean in one variant and a word plus a three-case code in
the other. [control.rs](control.rs) uses booleans for both. Both builds
produce identical constructor bytes. Following the actual sort symbol
from each constructor rejects the control. Its two tagged insertion sorts
are 525 and 599 bytes instead of 596 and 638. The word-key sort remains
identical. The comparison constrains code generation. It does not
establish the code cardinality, original types or JSON representation.

Two fresh builds with rustc 1.95.0, ThinLTO, 16 codegen units, opt-level
3 and overflow checks agree on [bodies.bin](bodies.bin) and the records.
Three relocation-qualified constructors, zero whole raw matches.
1,277/1,393 raw bytes and all 1,265 outside 32 four-byte PLT32 and
GOTPCREL fields agree. [census.py](census.py) checks every destination,
including the slots and resolved GOT values. It rejects each shifted
field, a low-bit flip at each unmasked byte and both one-byte extent
changes. FDE instructions and 32, 64 and 44 LSDA bytes agree. The FDE
comparison omits the CIE delta, start and LSDA pointer. The three
unrelocated short sorts are callee checks only, with no registrations.

## Reproduce

From the repository root on Linux x86-64 with new build directories.
[Offline log](offline.log) records versions, build warnings and results.
Neither the probe nor the captured node executes.

```sh
p=research/work-items/RE-001-map-row-variants-3cbae00
mkdir -p work
bash "$p/build.sh" i8m1
bash "$p/build.sh" i8m2
bash "$p/build.sh" i8ctrl control.rs
python3 -B "$p/census.py" work/i8m1 work/i8m2 work/i8ctrl
objdump -d -Mintel --start-address=0x3cbae00 --stop-address=0x3cbafbb artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3cb81c0 --stop-address=0x3cb839e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3cb67f0 --stop-address=0x3cb69c8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x436d300 --stop-address=0x436d554 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write to refresh the retained comparisons. From the earlier tree
stage the packet, run `python3 -B "$p/register.py"` then `make catalogue`.

## Limits

There are no literal or vtable operands in these constructor bodies.
The long sort, collection, growth and cleanup helpers, short-sort unwind
metadata, CIE/personality and full ELF placement remain open. Next check
whether the long sort via 0x64e8560 orders the same variants identically.
