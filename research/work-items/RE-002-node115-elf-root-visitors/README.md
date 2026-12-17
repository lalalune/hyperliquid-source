# RE-002 #3929 · Recover field layouts from root visitors

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI state roots and RR-04, base `337b04193`. The
[constructor packet](../RE-002-node115-elf-root-constructors/README.md)
pairs 1,080 RELRO descriptors with 878 distinct visitors. Which visitors
only hand their fields to a child-count-specific helper, and what receiver
layouts do they require?

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](visitors.rs) declares 212 receiver
layouts and passes one trait object per field to a helper generic over the
child count. [Replay](replay.py) tries every compiled body of equal length
on all 878 visitors. It matches 330 complete FDEs, 56,454 bytes. The only
differences lie in 5,424 bytes of PC32 and PLT32 fields, and 51,268 bytes
are equal before placement. Each visitor accepts exactly one layout. This
resolves 330 further RELRO code destinations on the base registry.

| Children | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Visitors | 125 | 85 | 34 | 36 | 25 | 10 | 6 | 9 |

The relocated operands are checked, not just masked:

* All 1,026 vtable operands resolve to 597 five-word RELRO descriptors
  with in-image methods. The size and alignment words of each equal those
  of the vtable the compiler emitted for that field. Equal compiled types
  always select one descriptor, different types select different ones.
* Receiver size and alignment equal those of every parent descriptor.
  Fields are aligned, do not overlap and fit in the receiver.
* The 22 helper destinations are FDE starts. Near its entry each compares
  its destination child count with the constant its callers require.

[Records](records.json) list, per FDE, the layout index and resolved
operand VAs, and per layout the compiled body, relocations, and vtable
size and alignment. Offsets in [bodies.bin](bodies.bin) are the
cumulative lengths of these bodies. All addresses are ELF VAs. No
captured code was run.

The layouts were written from the observed field offsets and descriptor
words, so a match confirms them and does not predict them. They establish
size, alignment, offset, visit order and type equality of visited fields.
Integer arrays stand in for leaf contents, and explicit padding marks
bytes that no visited field covers, which may hold fields left out of the
root. Names, semantic types, and the leaf and helper bodies remain open.
The helper in the source is a stand-in and is not compared.

The other 548 visitors contain branches, tail calls or local temporaries.
The largest group is 126 FDEs of 951 bytes that stage two pointer arrays
from a map, starting at 0x2d4fbc0. Next reconstruct these and the 22
helpers. No gate change.

Test results: [Offline tests](offline.log) cover changed receiver and leaf
sizes for every match, merged and split leaf types, each unmasked byte of
one body, shifted operands, and a wrong child count.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-root-visitors
for d in work/visitors-{a,b}; do
    mkdir -p "$d"
    rustc +1.95.0 --edition=2024 --crate-type=lib -Copt-level=3 -Coverflow-checks=true -Ccodegen-units=1 --emit=obj --out-dir "$d" "$p/visitors.rs"
done
rustc +1.95.0 --edition=2024 --test -Copt-level=3 -Coverflow-checks=true "$p/visitors.rs" -o work/visitors-test
work/visitors-test
python3 -B "$p/replay.py" work/visitors-{a,b}/visitors.o
python3 -B -m unittest -v tests/test_elf_root_visitors_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
