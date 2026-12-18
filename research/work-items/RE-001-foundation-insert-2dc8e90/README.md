# RE-001 #3906 foundation — nested ordered set at 0x2dc8e90

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 444c8a3ba9. Can swapping the outer key and inner set element
widths from the 0x2dbf410 model account for both cleanup calls and the
insert body? One relocation-qualified window. No gate change.

## Reproduce

From the repository root in fresh directories on Linux x86-64 with Python
3.12.3, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0 (LLVM 22.1.2).

```sh
p=research/work-items/RE-001-foundation-insert-2dc8e90
for n in 1 2; do
    bash "$p/build.sh" work/set$n
    bash "$p/build.sh" work/nset$n negative
done
python3 "$p/census.py" work/set1 work/set2 >work/set.log
python3 "$p/census.py" work/nset1 work/nset2 --negative >work/nset.log
cmp "$p/qualified.log" work/set.log
cmp "$p/negative.log" work/nset.log
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2dc8e90 --stop-address=0x2dc936d artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2447f90 --stop-address=0x2448340 artifacts/node/115/hl-node
```

build.sh uses the MIT two-crate probe from RE-001-foundation-insert-2dbf410,
map from RE-001-node115-foundation-l1map-insert-calls and allocator from
RE-001-foundation-entry-2dba5e0. It applies the borrowed temporary path
from RE-001-foundation-insert-2dc2a60 unless negative is supplied.
Both crates keep front and back consuming iterators reachable. No Cargo
dependencies. The link permits unresolved allocator references only to
drive ThinLTO. Never run the outputs. The comparison adapts the 0x2dc83f0
packet and uses RE-008-node115-l1map-entry-layouts for callers and imports.
The logs include versions, generated input hashes and object comparisons.
Initial generation used the positive census command with `--write`,
register.py with `--write` and `make catalogue`.

## Evidence

The .text FDE at ELF VA 0x11a571c covers [0x2dc8e90,0x2dc936d).
Direct E8 site 0x2754ea5 decodes from 0x2754e50. At +0x328 the lookup
compares an unsigned qword key. The ring uses a 32-byte row (+0x2aa)
with the value at +8. Replacement transfers three words into the return
buffer starting at +8 and sets the tag to one (+0x37c..+0x3a1).
A new insertion sets it to zero (+0x40d). Both bounds diagnostics resolve
to 0x642faf0, base/src/l1_map/entry.rs line 64 column 17. Together with
the compiled insert, that supports foundation ownership.

The two cleanup calls (+0x4b7 and +0x4ca) target 0x246e3a0 and
0x2428250. Both 139-byte FDEs match their respective nested and views
objects outside one PLT32 each. Both call 0x2447f90 at field +0x77.
That iterator reads a word at node offset 0xe6 (0x2447fd0) and walks
child links from +0xe8. This is consistent with eleven 20-byte keys and
zero-sized values. The Rust model uses L1Map<u64, BTreeSet<[u8;20]>>.
The representation and cleanup support these widths. Original names,
set semantics and uniqueness of this model remain inferred.

## Results and controls

Two clean builds agree. The complete 1,245-byte FUNC has 1,161 raw equal
bytes and all 1,161 outside the 21 PC32, PLT32 or GOTPCREL fields agree.
Only actual four-byte RELAs with addend -4 are excluded. Each destination,
symbol consistency and zero object operand is checked. A one-byte
shortening, extension and every single low-bit flip fail. The unmodified
vacant insertion grows to 1,257 bytes and is rejected. The positive LSDA
at 0x2823c4 agrees. CIE comparison excludes the personality pointer.
FDE comparison covers range, augmentation size and CFI without trailing
zero padding. Record lengths, CIE links, PC and LSDA pointers remain open.

The 289-byte ring search at 0x24c5a70 is raw equal. No helper credit.
0x2483b90 differs at 19 non-field bytes. Target / compiled lengths differ
at 0x23b24d0 (456 / 455), 0x24bdcb0 (289 / 288) and 0x24ffd40
(632 / 1,917). No vtable operand identified. Indirect callers, recursive
callee and data closure, original compiler partition, runtime behavior
and whole ELF remain open. Next isolate why the consuming ring drop at
0x24ffd40 inlines more teardown in this probe.
