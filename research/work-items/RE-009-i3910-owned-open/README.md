# RE-009 #3910 · Owned core database open at 0x57c6530

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c6aea93ba7 plus the home-scan and archive-cleanup packets.
Static ELF VAs. No captured code or rebuilt executable ran.

## Result

The [MIT core-open probe](../RE-009-node115-core-open/probe.rs) and
[its cache helper](../RE-009-node115-core-open/cache/cache.rs) reproduce
the full 2,948-byte 0x57c6530..0x57c70b4 FDE. The earlier
[owned-open comparison](../RE-009-node115-owned-native-open/README.md)
had a 1,148-byte candidate. Here two codegen units for the bin, ThinLTO,
overflow checks and the probe's existing separate open_raw profile leave
the options collection and raw open outside the caller. Changing just the
bin to three codegen units gives 1,147 bytes and a call to open_cf. This
is a sufficient compilation context. The original build settings and
private source are unknown.

[Unplaced Rust object body](bodies.bin), 2,667 raw agreements and
2,588/2,588 outside actual RELA fields. One relocation-qualified storage
window, zero raw-equal. The 90 fields are 14 PC32, 19 PLT32 and 57 GOTPCREL.
The PC32 at +0x7b6 uses addend 10 for the second load within the same
30-byte null-handle message referenced at +0x7c1. The other addends are -4.
[census.json](census.json) preserves all symbols, field offsets, observed
destinations and dynamic bindings, raw differences and exception records.
The verifier requires all 603 instructions to decode and all RIP memory
operands and direct calls to correspond exactly to the field sets.

## Observations

* 0x543e63e in the 451-byte FDE starting at 0x543e5b0 calls this entry.
  The first-party Locations are db/src/owned_db_home.rs 72:37 and
  db/src/rocks_db.rs 58:49. The three db_options.rs Locations are 650:9,
  3065:13 and 56:86. The error table at 0x64b0c50 has size 24, alignment 8,
  drop 0x57e1950 and formatting method 0x57e9100. The script checks its
  first 32 bytes including dynamic pointer destinations.
* The probe clones the indexed directory owner, checks the home, supplies
  the 16 GiB default through saturating conversions and configures 32 KiB
  blocks and a 128 MiB write buffer. The first eight native symbols cover
  block options, cache creation and installation, block size, options
  creation, create-if-missing, write buffer and block table factory.
  Four more cover releases. All twelve resolve through checked GOT slots.
* 0x57c683b calls 0x5b9ae60, 0x57c69b4 calls 0x5828940 and 0x57c701a
  calls 0x57e55a0. These bindings confirm the
  [shared instance study](../RE-009-node115-core-l1-open-instance-sharing/README.md).
  The Rust open_raw reference for rocksdb_open resolves through 0x64e6f90
  to 0x5d33cb0. The probe's native calls remain unresolved at link time.
  The C function names here are inferred from compiler symbols.
* The verifier follows the ELF symbol section even when an alias names
  another instantiation. Nine distinct children match outside relocations,
  with their FDE instructions and compiler exception sections checked.
  They are 0x52487b0, 0x57e2c00, 0x57e2fe0, 0x57e5320, 0x57e55a0,
  0x5828940, 0x5b21a70, 0x5b9ae60 and 0x5c409d0. The two 161-byte
  OptionsMustOutliveDB drops are distinct CGU symbols. No helper gets
  new credit. Three children fail the extent check, compiler versus
  target, at 0x5a007c0 (3650/825), 0x57e1970 (170/206) and 0x51df460
  (922/938). The unwind resume stub is tracked separately.
* FDE 0x1376ac8 agrees on extent and CFI. The shared CIE check resolves
  the personality field and the complete 228 bytes of the compiler LSDA
  agree at 0x3cd9d8. Truncation, shifted code, shifted LSDA and changing
  one bit at each of 2,948 positions fail the combined comparison.
  Operand controls use the original observed destinations. They do not
  establish independent placement.

## Evidence

Change types: non-ui

Test results: Two independent build directories, each with the two-CGU
candidate and the three-CGU control. Both replays agree. Linux x86-64,
rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7. From repository root with the offline Cargo cache,
libclang and unused work/core13-a and work/core13-b directories run

```sh
d=research/work-items/RE-009-i3910-owned-open
for t in a b; do
  bash "$d/build.sh" "$t"
  python3 -B "$d/census.py" "$t" >"work/owned-open-$t.log"
  cmp "work/owned-open-$t.log" "$d/offline.log"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Proof of change: The build uses the core-open Cargo.lock
`fabbaa0dc13ce368fa9c4eac961ba9eb03a8047d5cd8b40f926709e191748196`
and relocates the two relative path dependencies in a scratch copy.
The existing wrapper adds inline(never) to open_raw in an isolated
rocksdb 0.21.0 copy and sets the cache crate's likely branch weight to
8192. It checks db.rs before and after the edit. The empty native archive
and unresolved-symbol flag allow static extraction of the Rust objects.
The resulting linker products cannot be used as runnable databases.
Register with `python3 -B "$d/census.py" a --register` then `make catalogue`.

Runtime logs: [offline.log](offline.log) covers the build comparison,
negative cases, shared helpers and unresolved children. No native C++
implementation, complete helper closure, transitive vtable identity,
private dependency graph, whole storage denominator or gate change is
claimed. Next isolate 0x5a007c0 and compare the directory check's format
and substring-search callees.
