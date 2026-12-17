# RE-002 #3929 · Crossbeam epoch TLS destruction on node #115

Linux x86-64 ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

**Coordinator candidate** — upgrade existing rust-std window
`node115-deps-wave-join-26a0570`, [0x26a0570, 0x26a05ca), from 70/90
raw equal with 20 relocation bytes to 90/90 linked, zero masks. No new
denominator bytes. The [raw replay](offline.log) includes the regenerated
body and SHA-256. No registry or gate edit.

**Observed** — the vendor inventory's four files and build provenance's
first directory occurrence at file offset 0x441105 agree with the ELF.
Neither record supplies a version. Following R_X86_64_RELATIVE pointers
to the full paths yields 25 records with seven distinct coordinates.
The [earlier epoch proof](../RE-002-node115-crossbeam-epoch-link/README.md)
covers 0x168abe0 and 0x168ad30. This consumer sits outside that run.

The 221-byte initializer at 0x26a0490 calls 0x168ad30, loads the destructor
address into RSI at 0x26a0524 and calls through 0x64e0510. Its own release
path supplies the internal.rs location at 0x64372b0. The verifier checks
the FDE index against signed PC-relative .eh_frame starts and ranges,
decodes both bodies and checks local branch destinations. It regenerates
the destructor from [a pin consumer](probe.rs) with rustc 1.95.0, -O,
overflow checks and consumer ThinLTO. The object supplies each relocation
kind, offset and -4 addend. No target instruction bytes enter the build.

| Field offset | Reference | Placement evidence |
| --- | --- | --- |
| 56 | Local::finalize | unique relative slot 0x64e1fb8 to 0x168abe0, also used by initializer |
| 65 | internal.rs | initializer's overflow LEA at 0x26a0560 |
| 71 | subtraction overflow | unique slot 0x64df848 to 0x1681e40 |
| 78 | DtorUnwindGuard | eight 37-byte FDEs with matching leading literal load, only 0x262d960 links exactly |
| 86 | panic_in_cleanup | unique slot 0x64df4c0 to 0x1680cab |

The abort text appears 14 times. The guard selection is a bounded fit
against the complete target body, corroborated by the catalogue.
Its downstream calls, LSDA semantics and the initializer's other
relocations remain outside this comparison.

**Inference** — the generated destructor sets the TLS state byte at +8
to 2 and releases only prior state 1. The checked decrement at +0x820
and zero test at +0x818 agree with Local::release_handle's handle and
guard counts. The last handle with no guards reaches finalize. A zero
prior handle count branches to subtraction overflow.

**Source discrimination** — the Rayon probe lock pins the 0.9.20 and
crossbeam-utils 0.8.23 archives by checksum. The net-utils Cargo patch
selects local 0.9.21. Both epoch inputs use the same utils archive and
remapped vendor prefix. Both produce identical code when assigned the
peer location address. Only 0.9.20 emits the matching path, length,
line 507 and column 31. The local 0.9.21 internal.rs adds five lines
around the sanitizer-dependent epoch load and emits 512:31. This rules
out that unchanged location record even though the machine code agrees.
The catalogue's mixed version labels on epoch methods cannot settle the
original lock, local edits, features or private caller identity. Other
versions may share the coordinate. No whole-crate equivalence claim.

## Offline replay

Tested on Boat Linux AMD64 from base
`62fe650d5511418f728c99268d5384e4e148f543` with Python 3.12.3,
pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0 (59807616e), LLVM 22.1.2.
The two cached crates retain upstream MIT/Apache-2.0 terms. The verifier
uses sequential rustc invocations in work/ and never runs a probe or node.
Six corrupted bodies must fail all placement trials. A seventh mutation
must fail branch validation independently of the digest.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-crossbeam-epoch-proof
make doctor
make verify
python3 "$p/verify.py" > work/epoch-replay.log
cmp "$p/offline.log" work/epoch-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor completed with analysis ready and exact rebuild unavailable.
The full integration suite and catalogue review remain with integration.
