# RE-002 #11389 · Resolve the 88-byte descending quicksort cold tail

Foundation, rust-core. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6d6ae590ab8ef55f399b7fcb872c7fb54341dc17. Static ELF VAs only.

## Controller handoff

Use the placed hex and matching hashes in offline.log for existing
node115-p05-f88sort-2edb8d0 and node115-p05-f88sort-2ef1b80.
Retain the original compiler output and relocation evidence.

| Full FDE | Compiler equality | Placed equality without masks |
| --- | --- | --- |
| [0x2edb8d0,0x2edbeb1) | 1485/1505 | 1505/1505 |
| [0x2ef1b80,0x2ef22e9) | 1853/1897 | 1897/1897 |

## Evidence

The ELF contains multiple copies of the panic data. The preceding
0x2ef15c0 and following 0x2ef22f0 FDEs independently predict all
five RIP-relative references in the last 47 bytes. Neither measured
body supplies displacements for placement. Both siblings select
0x64258f for the nine bytes of "mid > len", 0x6461480 for quicksort.rs
77:31 and 0x6461498 for 71:23. The two 24-byte compiler records agree
in full before dynamic relocation. Their pointer fields have absolute
object relocations to the same 95-byte compiler path and target
RELATIVE addends 0x440d59. Reversing these records changes +1863 and
+1881. The two builds give different anonymous section names. Each
build independently checks the referred data and yields identical code.

The early path calls small sort, which calls the raw-exact 573-byte
sort4_stable twice. Quicksort also calls the previous packet's pivot,
itself through the GOT and drift directly. PLT and GOT addresses come
from objdump and dynamic relocations, with the panic helper VAs taken
as existing anchors. Each displacement uses S+A-P. Omitting any of
16 fields or changing one bit at any of 3,402 positions fails equality.

## Reproduce

From root, use the [previous packet](../descending-pivot-88/README.md)
build commands and FDE index. Same locked offline Rust 1.95.0 ThinLTO
5/8 CGU objects, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42.

```sh
e=research/work-items/RE-002-node115-i11389-a/descending-quicksort-88
python3 "$e/place.py" | diff -u "$e/offline.log" -
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

Assignment make verify passed before the first increment. Baseline
make catalogue-check failed at byte_progress.py:390 on missing evidence
pins. No shared files edited. No additional coverage length, full
gate, LSDA, imported implementation or original type claim. Next
trace the outer caller at 0x2f10640 for payload construction evidence.
