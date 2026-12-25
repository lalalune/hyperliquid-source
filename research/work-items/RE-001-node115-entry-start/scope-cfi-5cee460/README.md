# RE-001 #3929 / Do the writer and drop frames share the same unwind path?

Linux x86-64 node #115, node runtime to foundation, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f5f3fc92b0d313ab39b4d01a9f5d5df6dc858431. Reuses the independent
scope-joint-5cf1a20 Rust object build with licensed std and its single
LLVM inline decision. No new Rust source or runtime execution of #115.

## Reproduce

From the repository root with work/ present, x86_64-unknown-linux-gnu,
rustc 1.95.0 (59807616e, LLVM 22.1.2), GNU readelf 2.42, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7.

~~~sh
e=research/work-items/RE-001-node115-entry-start/scope-cfi-5cee460
(cd "$e" && sha256sum -c MANIFEST.sha256)
python3 "$e/replay.py" >work/cfi.log && cmp work/cfi.log "$e/offline.txt"
~~~

## Evidence

Change types: non-ui
Test results: joint double builds, synthetic sink tests and entire prior
log replayed. Four same-role LSDA swaps and a bit flip at each compared
byte rejected. Runtime logs: offline.txt includes object and target
records, search entries, relocation types and the preceding log digest.
Proof of change: prior comparisons established code and LSDA contents
separately. Here the actual .rela.eh_frame section references connect
each body to its own LSDA and CIE. The target .eh_frame_hdr at 0xb9ea40
uses signed data-relative pairs. Exactly one pair per selected PC resolves
to the following complete records in .eh_frame (base 0xca6ed8).
All coordinates below are ELF VAs.

| Function | FDE | LSDA | Raw equal | Placed equal |
|---|---|---|---:|---:|
| 0x5cee460 | 0x13d3be4 | 0x403d18 | 73 | 84/84 |
| 0x5cf1a20 | 0x13d41c0 | 0x404048 | 73 | 84/84 |
| 0x5cf17c0 | 0x13d4170 | 0x404034 | 69 | 80/80 |
| 0x5cf3090 | 0x13d4584 | 0x4042ec | 69 | 80/80 |

## Implementation and comparison

FDE +4 is the backward distance to the shared CIE at 0x103d604.
At +8 and +17 apply the emitted PC32 relocations with zero addends
to the function and LSDA respectively. The CFI programs and padding
from +21 match unchanged. The 32-byte zPLR CIE matches 28 raw and
32 placed using the indirect PC32 field at +19. Its object pointer
has R_X86_64_64 to rust_eh_personality. Target slot 0x64efa28 has
the same zero storage with RELATIVE addend 0x5cad7b0. This selects
the existing node115-std-5cad7b0 comparison. Its 1439-byte digest,
FDE extent and shared CIE were rechecked. The personality attribution
uses that existing catalogue evidence.

## Results and limitations

312/360 raw and 360/360 placed across four FDEs plus one CIE, no masks.
The slot and 72 LSDA bytes are separate. No coverage inference from
the header count, new registry entry, first-party credit or gate.
The check does not rebuild the personality, execute an unwind or prove
a complete link. Next join the report wrapper and vtable from
scope-stderr-5cf3090 with the joint writers in one Rust build.
