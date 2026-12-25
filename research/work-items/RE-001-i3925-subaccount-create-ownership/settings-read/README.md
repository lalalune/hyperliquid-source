# RE-010 #3925 · Actor and child settings lookup

Vaults cross-module packet, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6528422b932d49bf9bb8c36c643e7a7886c75869. MIT.

## Reproduce

From repository root with Python 3.12.3, binutils 2.42 and rustc 1.95.0.
Two optimized std-only object builds and two fixture executables must
reproduce byte for byte. Only the independent driver runs natively.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-read
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

[Caller](../caller-handoff/README.md) sites 0x285cc29 and 0x285cc51
use slot 0x64e6a50. [Replay](check.py) resolves it to the complete ELF VA
FDE [0x3c18260,0x3c18389). Previously [write replay](../settings-write/README.md)
supplied both buffers. The reader distinguishes three sources.

* All ff or all fe across exactly 20 bytes bypass the map and return
  five zeros, absent group and zero final double.
* Other keys call 0x4716f00 with reader state+176 (handler state+0x888)
  and key. Null or zero first byte selects four doubles from reader
  state+104 followed by zero, absent group and final double 1.
* A nonzero first byte selects stored fields at +8. The u32 at +112
  controls eight additional doubles at +48. Final double is at +120.
  These offsets agree with the caller's qword marker and payload.
  This identifies a shared base and layout, without proving persistence.

The target leaves output bytes 108..111 untouched. For an absent group
it leaves 40..103 untouched on bypass/default, but stores incoming
post-call XMM3..6 on the stored path. The interpreter poisons those
registers with a5. Neither that fill nor padding is a semantic field.
The caller can physically copy both areas.

## Implementation and comparison

[Independent Rust](lookup.rs) models this with an optional group and
nonzero kind. Names and types are inferred. [Driver](driver.rs) supplies
the map result. [Raw log](offline.log) includes both disassemblies,
relocations, complete body hashes and sample input, physical output and
logical output. Input is key, selector (2 means null), little-endian
kind. Logical output begins with call count, zeroes inactive doubles
and omits padding. SHA-256 covers concatenated triples for all cases.

10,218/10,218 comparisons passed including both bypasses, every single
byte substitution and 16 map cases. All 71 decoded instructions visited
in aggregate. Four mutations of key masks, marker and final field diverged.
The stored fixture sets a high marker byte even when the low byte is zero.

Controller candidate for extent-mismatch only, target 297 bytes versus
288 in .text.settings at symbol offset zero. No aligned comparison,
masks or identity credit. Rust copies the aggregate on hit and uses
GOTPCREL find where the target calls directly. Three PC32 references
at object offsets 0x18, 0x40 and 0x48 resolve to .rodata.cst16 offsets
0,16,32. All 48 bytes agree with the respective target operands at
0x453b70, 0x455bb0, 0x4543c0. No unique data coverage claimed.

No gate request. Map semantics and linked relocation closure remain
open. Next trace 0x4716f00 through the native row index and stride
to check that lookup consumes the same child row written at creation.
