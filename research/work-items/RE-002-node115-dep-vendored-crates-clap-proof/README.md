# RE-002 #3929 · clap at the node #115 argument lookup boundary

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `0c37eee98081b1c3fe9656bb2b119c95d334ada4`. Static analysis only.

## Findings

* Coordinator candidate **[0x4e4ca30, 0x4e4cba7)**, 375 bytes, 98 instructions.
  Public clap 2.34.0 ArgMatches::value_of with a borrowed string gives
  353 raw equal bytes and 375 equal after applying six compiler relocations.
  All 351 bytes outside the fields agree. One data reference requires choosing
  among four identical strings by comparison. Treat this as a conditional
  linked match. The compiler section is `.text.lookup` in work/clap-proof/probe.o.
* Adjacent **[0x4e4c8e0, 0x4e4ca21)**, 321 bytes, 94 instructions,
  gives 311 raw and 321 linked equal bytes. Already catalogued as
  `node115-zforks-w3-vendored-crates-4e4c8e0` with an ArgMatcher::is_present
  label and two version leads. ArgMatches::is_present produces that same
  code. The symbol attribution remains ambiguous. No additional credit here.
* The [prior caller model](../RE-012-node115-hl-node-args-from-clap/README.md)
  reported calls for chain and key. The verifier rechecks both literal
  slices, R14 passed in RDI, direct calls and RAX tests. It decodes two more
  caller FDEs at 0x564d390 and 0x5654bf0 with 2 and 20 calls respectively.
  The 24 sites are bounded to those three callers. The earlier 598-byte
  caller model still has its original layout gap.
* At 0x4e4ca3e an empty table branches to a zero return. The lookup probes
  16 control bytes at a time and compares equal-length keys via bcmp.
  On equality 0x4e4cb4c checks for zero values. The next block loads the
  first value's pointer and length and calls through 0x64dfca8. A result
  tag of one branches to 0x4e4cb8e with the 35-byte UTF-8 error message
  and a Location pointing to arg_matches.rs line 121 column 40. This
  supports the public first-value and invalid-UTF-8 expect semantics.

## Provenance and limits

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) agree with
11 source paths starting at file offset 0x43682a and no version suffix.
[build.sh](build.sh) checks the four public archives against the prior
[lock](../RE-002-node115-clap-alloc-roles-link/clap.lock). Clap 2.34.0
(MIT, SHA-256 a0610544180c38b88101fecf2dd634b174a62eef6946f84dfc6a7127512b381c)
uses no default features in this probe. Direct rustc 1.95.0 builds use
bitflags 1.3.2, textwrap 0.11.0 and unicode-width 0.1.14 with cjk.
Remap the clap root to the observed vendor path. The rlibs use -O.
The three-method consumer at opt-level 2 keeps hash_one out of line.
Count supplies another use and receives no comparison credit.

A lookup-only -O experiment produced 714 bytes. With all three methods
at opt-level 3 the lengths agree but 205 lookup and 175 presence bytes
differ even excluding that object's relocation fields. These are fixed
offset differences, including instruction shifts. No inference of production
optimization flags, Cargo.lock, private changes elsewhere, unique upstream
release or whole-crate identity follows. No local patch was needed here.

## Evidence

[verify.py](verify.py) checks the indexed .eh_frame entries against the ELF,
including the CIE encoding and PC-relative bounds, and validates internal
jump destinations. It uses catalogue hashes for three helper placements.
The hash_one placement is constrained by the adjacent presence body, whose
call at 0x4e4c933 uses the same destination. Its separately compiled helper
is outside the comparison. The catalogue labels 0x16815e0 from_utf8_mut
while the compiler requests from_utf8. The address is compatible with both
uses here and does not identify a unique Rust symbol. The bcmp GLOB_DAT
import has no offline runtime address. Two helper GOT slots and the source
Location pointer use unique RELATIVE addends. The source path, length,
line and column agree with the compiler record.

Apply PLT32 (4), GOTPCREL (9) and PC32 (2) as destination plus addend
minus field VA, with GOT destinations denoting slot VAs. Enumerate the
four literal placements before comparing full bodies without masks. Only
0x918811 wins. The three others each differ by three bytes. Flip one bit
at the entry and separately in each relocation field of the target copies.
All 11 corruptions fail the same full comparison. [offline.log](offline.log)
retains hashes, edges, call bytes, field offsets and comparison results.

Run from the repository root with the FDE index materialized. Only missing
pinned archives require a download. Builds are serial. The verifier is offline.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-clap-proof
make doctor
make verify
bash "$p/build.sh"
python3 "$p/verify.py" >work/clap.run
tail -n+7 "$p/offline.log" | diff -u work/clap.run -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both make checks passed on the base. No captured code ran and no shared
registry, gate or progress record changed.
