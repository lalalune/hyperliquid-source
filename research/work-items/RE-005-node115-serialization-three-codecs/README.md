# RE-005 #3929 · Three serialization codecs on node #115

Linux x86-64, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout 591b08e54d. Can three independently compiled callers
from existing MIT packets be counted once each under the serialization
codec inventory, including their unwind and reference checks?

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e), run

    q=research/work-items/RE-005-node115-serialization-three-codecs
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    python3 -B "$q/rebuild.py" > work/three-codecs.log
    cmp work/three-codecs.log "$q/offline.log"

The initial export used --write. To reproduce registration use --register
and then make catalogue. Registration uses upsert_windows and rejects
other entries overlapping these intervals. The index pins evidence hashes.
Only fp-serialization.json receives windows. Static compilation and ELF
inspection only. The harnesses use rustc directly, checked overflow,
opt-level 3, v0 symbols and ThinLTO. The client and nine-arm builds use
four codegen units and the map uses seven. Builds run in series. Build
products under work/ are never executed.

## Evidence

All addresses are ELF VAs. The three prior packets preserved the Rust
inputs and comparisons. None of these three intervals was registered at
the reference checkout. The new replay authenticates their manifests,
compiles each body twice, compares both outputs with the prior export,
and checks the target unwind index, actual FDE, instructions and E8
calls in each listed parent. The five sites below are bounded xrefs.

| Interval | FDE | Parent and call sites | Raw equal | Fixed equal | Fields |
| --- | --- | --- | ---: | ---: | ---: |
| [0x4eff5f0, 0x4eff946) | 0x130928c | 0x4e49490 at 0x4e49570, 0x4e495f8, 0x4e49767 | 775/854 | 770/770 | 21 |
| [0x5200490, 0x5200806) | 0x133183c | 0x5aaa810 at 0x5aaa87a | 859/886 | 854/854 | 8 |
| [0x581d360, 0x581dc24) | 0xf9bf64 | 0x5823210 at 0x58233c9 | 2152/2244 | 2120/2120 | 31 |

- [ClientBlockWireOrTx](../RE-005-node115-resolve-serialization-4eff5f0-proof/README.md)
  supplies build.sh and caller.json. The reader selects a block or a
  byte vector. The error path references the 19-byte name at 0x919611
  and the 0..1 range at 0x451270. The byte callback is 0x5b56950.
  The Arc slow path uses the relative slot 0x64e4f98 to 0x5a8d7c0.
- [Peer map](../RE-005-i3929-serialization-rebuild-peer-map-writer/README.md)
  supplies model.rs, probe.rs and comparison.json. The writer passes a
  four-byte zero to the scalar encoder. Its B-tree error site at 0x64a3718
  uses a RELATIVE pointer to 0x43a956. The object relocation, path bytes
  and line 534 column 47 agree. The unwrap slot points to 0x1680c10.
- [Nine-arm writer](../RE-005-i3929-serialization-rebuild-body9-writer/README.md)
  supplies replay.py build() and observations.json. All nine PC32 entries
  in the compiler table refer into the writer. Subtracting the entry offset
  from the symbol value plus addend gives each label offset. The resulting
  nine displacements from 0x935adc reproduce all 36 table bytes. No table
  bytes are credited to the code intervals.

## Implementation and comparison

bodies.bin stores the untouched function sections in the order above.
records.json contains complete differences, object symbols, offsets, kinds,
addends and expected destinations from the earlier binding records. Only
the disjoint four-byte PC32, PLT32 and GOTPCREL fields with addend -4 are
masked for the fixed-byte count. Each unplaced field is zero. The replay
checks the operand at the end of the corresponding call or lea and decodes
the actual signed displacement against its expected destination. There
are 3,786 raw equal bytes and 3,744 equal bytes outside 240 field bytes.
All three comparisons qualify only with relocation normalization.

The signed-bundle unwind verifier checks CIEs including the zPLR personality
slot 0x64efa28 in place of the object PC32 reference. The CFA programs match
over 63, 59 and 55 bytes. Parsed LSDA bytes match over 56 and 15 bytes,
excluding trailing section padding. The nine-arm writer has a zR CIE and
no LSDA. The replay rejects a bit flip at each target byte, truncation,
a changed CFA opcode, an incorrect FDE length and each altered LSDA.

The 25 distinct local code targets, including indirect destinations and
the byte callback, have complete FDEs. The replay checks each against its
own pinned registry source and relocation mask. Six needed normalization
at the reference checkout. No helper or twin is counted again. The shared
bindings check the memcpy import and _Unwind_Resume PLT separately.

## Limits

Names, private type layouts and compilation boundaries remain inferences.
The underlying caller models use stand-ins for some payload and allocator
operations. Independent helper builds do not establish a shared link,
transitive data or vtable identity, or the runtime behavior of these
callers. No captured code was run. No gate change is requested. The two
remaining serialization inventory intervals are the header readers at
0x2cdc130 and 0x59d5ea0. The next comparison needs the correct vector
cleanup sharing and separate unwind paths in both readers.
