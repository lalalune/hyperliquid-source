# RE-002 #11390 · Resolve ordinary Rust frames through imported symbols

Foundation, node #115 Linux x86-64 ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 229ffea7c77858a5c4d87373c566c65a261bc510.
The raw-body packet excluded 1,417 frames with text relocations.
Can external symbol references predict whole bodies and bind their FDEs?

## Evidence

Change types: non-ui

Test results: Two identical offline runs on Linux with Python 3.12.3,
pyelftools 0.33, GNU ar 2.42 and published Rust 1.95.0 x86-64 Linux
sysroot objects (MIT OR Apache-2.0). No rebuild or node execution.

```sh
p=research/work-items/RE-002-node115-i11390-a/sysroot-import-frames
python3 -B "$p/compare.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log pins the sibling replay and object digests.
BODY records contain archive crate, source FDE offset, target PC range
(end exclusive), section, unlinked and target hex and target SHA-256.
GOT records identify displacement VA, symbol, slot and six surrounding
bytes starting two bytes before the field. FDE rows give FDE and CIE
VAs, object and target hex and target SHA-256.

Proof of change: Controller upgrade candidate node115-std-surface-5c72e30
(rust-core specialization emitted by libstd) has 11/14 raw bytes in the
catalogue. The drop of Option<ChildStdin> reads edi from [rdi], compares
it with -1 and returns on equality. Otherwise ff25 at 0x5c72e37 tails
to close via 0x64dfe78. Subtracting 0x5c72e3d predicts 3b d0 86 00 at
+9 and closes 14/14 bytes after placement. FDE 0xfe07b4 confirms the
14-byte extent. Keep the unlinked comparison and upgrade in place.
The other 22 code hashes already have full matches. For example alloc
String Drain drop at 0x141e6e0 calls memmove via 0x64df568 at +74.

## Implementation and comparison

Replay the exact-body baseline, then take ordinary object frames with
only GOTPCREL type 9 references, addend -4 and one undefined-symbol
GLOB_DAT slot per name. Resolve independently from .rela.dyn and .dynsym
before comparing all same-size .text FDEs. Compute slot minus field VA
minus four. No masked fields. Of 164 eligible records, 133 have no hit,
five have two hits and three of the 26 single hits alias one read body.
Exclude all eight ambiguous sources. The remaining eight core, one alloc
and fourteen std bodies match 2,542/2,680 raw and all bytes after 43
placements. Their frames match 690/840 raw and all bytes after computing
the CIE distance and PC displacement. CIE matches raw. Moving any slot
by eight bytes fails, as do first opcode, displacement, CIE encoding
and six frame mutations per match.

## Results and limitations

Propose only the 23 logged .eh_frame ranges for new metadata review.
The shared CIE is already in the sibling packet. Symbol names establish
static import slots only. Dynamic resolution, generic ownership and
whole ELF remain open. No gate requested. Next distinguish duplicate
_Unwind_GetTextRelBase and _Unwind_GetDataRelBase wrappers through
the personality vtable relocations.
