# RE-002 #3929 · Nullable 32-byte box destruction in #115

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Catalogue baseline and tested parent `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`.
The Boat checkout reported missing Git object 82f5d4e3a23ea8bd5bbc52d02582083a94a23bf5
during automatic sync. Recheck overlaps on integration.

## Evidence

Change types: non-ui

Proof of change: 27 complete 75-byte foundation / rust-core candidates absent
from that catalogue, 2,025 bytes compared. Zero raw-equal bodies, 27
relocation-qualified, 1,617 raw-equal bytes, 1,593/1,593 equal outside
108 four-byte fields. No registry or gate change. The VA table in
[offline.log](offline.log) gives starts, direct destinations, equal counts and
target bytes. Use [probe.hex](probe.hex) offset zero for each source.
Eleven already registered siblings (OLD in the verifier) are excluded.
Two other prefix matches request 40 and 152 bytes and fail the layout test.

Test results: run from repo root with the existing node-115 FDE index.

```sh
make doctor
make verify
P=research/work-items/RE-002-node115-dep-rust-core-ptr-and-drop-proof
python3 "$P/verify.py" > work/ptr-replay.log
diff -u "$P/offline.log" work/ptr-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records the static Python replay,
including five rejected one-bit mutations of the first target body or LSDA.
The compiler invocation is `rustc +1.95.0 -Ccodegen-units=1 -O --emit=obj
$P/probe.rs -o work/probe.o` with a temporary output directory in replay.
No binary is linked or run. The verifier checks the target hash, .comment,
commit path bytes and both prior provenance and vendor inventory records.
The inventory has no core or rust-core directory. Rust 1.95.0
`59807616e1fa2540724bfbac14d7976d7e4a3860` is the replay compiler and
sysroot pin. There is no separate core crate pin established here.

## Observations and interpretation

The MIT probe drops an Option<Box<D<4>>> by value. Its opaque destructor
retains a pointer argument and may unwind. An initial library build used an
indirect destructor call, and passing just the first word through black_box
in a binary build introduced a load before the call. Passing the reference
through black_box in the single-unit binary object reproduced the direct
call. The allocator shim only models this deallocation and cannot allocate.

For each matching indexed extent the replay reads the actual .eh_frame
CIE encoding, FDE PC and range and PC-relative LSDA pointer. It decodes
the full body. Null branches to +40 and returns at +47. Otherwise the
+12 call receives the saved allocation pointer. The object and target
12-byte exception tables agree, including cleanup for [9,17) at +48.
Normal flow tail-jumps to deallocation, while cleanup calls deallocation
and resumes unwinding. Both pass size 32 and flags zero.

Only the following signed little-endian object RELA fields differ. All
addends are -4. Target destinations use field end plus signed displacement.

| Offset | Object type | Target check |
| --- | --- | --- |
| 13 | PLT32 | One of eight 365-byte FDEs matching catalogue hashbrown 0.17.2 RawTable Drop symbol suffix 5cd238454d4d1247E and body digest |
| 36, 63 | GOTPCREL | Same slot 0x64df4a0, RELATIVE to 0x635de30, catalogue _rjem_sdallocx |
| 71 | PLT32 | 0x63f0a50 PLT jump via 0x64ee178, JUMP_SLOT _Unwind_Resume |

The helper identifications reuse relocation-qualified catalogue comparisons.
The probe models the call boundary only. It does not rebuild the table
destructor, identify its element type, predict which copy the linker chose,
or establish the original ownership type. Equivalent nullable wrappers
remain possible. The allocator symbol is a catalogue inference. Compiler
and library paths cannot exclude private patches. Original flags, Cargo
graph, linked placement and whole-node equivalence remain open.
