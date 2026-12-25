# RE-009 #3910 · Archive scan placement and full-pair replay

The complete 1,484-byte scan at `0x2698000..0x26985cc` agrees with a
native Rust rebuild after resolving all 41 compiler fields. The earlier
[range scan](../RE-009-i3910-storage-dec24-range-scan/) used a stand-in
for the cursor and row. It produced the same unplaced bytes. This packet
also checks the native build with real RocksDB and the repository's
archive decoder, then places both compiler results using separate #115
evidence. It strengthens the existing window without adding a second one.

The sole target is Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The blocking task calls this function at `0x2b23327`. Its FDE at
`0x112b9ec` gives the start and length. The code has 326 instructions
and 46 internal branches.

| Comparison | Bytes equal | Body SHA-256 |
| --- | ---: | --- |
| [Unplaced compiler output](rebuilt.hex) | 1,330 / 1,484 | `b8e8b2da096672f304d6b1efc403e323ae08ed3ed72af3221ec56cc8392f9405` |
| Outside 41 disjoint four-byte RELA fields | 1,320 / 1,320 | |
| [Placed compiler output](placed.hex) | 1,484 / 1,484 | `ef4bd70caf1422fb2f31423bb721595dbf3e45258f986349057b98b84816bd29` |

## Native source and parser controls

[scan.patch](scan.patch) applies after the
[point-reader patch](../RE-009-node115-point-reader-shape/point-match.patch)
to private copies of the archive-block crate and the
[prior scan probe](../RE-009-i3910-archive-scan/). The probe's private
manifest and lock use bytes 1.11.1 and include the point patch's anyhow
dependency and the node115-db shlex dependency. The probe builds offline
with rustc 1.95.0, ThinLTO, overflow checks and 32 codegen units for
archive-block. All eight [scan.rs](scan.rs) specializations run on the
same synthetic RocksDB 8.1.1 keys. Two Linux builds in separate target
directories, each reusing its own native dependencies, gave the same
primary body, seven control bodies and all 1,452 output rows. The
[log](offline.log) records the final Rust rebuilds with node115-db
sources from 6b47bd2d31. The archive scan probe and point patch are
unchanged through 70774d9051.

The target tests the suffix length at `0x26982f2`. The empty arm sets
ECX to zero at `0x2698320` and skips the key. Eight bytes produce a
byte-swapped u64 at `0x2698305` and set ECX to one. Other lengths skip
the row. The optional part loop in the range-scan harness suggested
iterating over zero or one part after rejecting malformed lengths.
Applying `map_err(drop).ok().flatten()` in the loop keeps the optional
tag in a register through both comparisons. Mapping the row error to
unit before taking the Option reproduces the split row move. The
append helper lives in its own module to keep pair cleanup out of line.
These are source hypotheses. Mapping the key error through the identity
function produces identical code, so the precise error conversion is
underdetermined.

[comparison.json](comparison.json) preserves each variant's raw bytes
and digest. The consuming parser in `scan_chunks` still gives the earlier
negative result of 1,452 bytes. It delays the byte swap until after row
decode. Explicit slice conversion with a default yields 1,516 bytes,
direct matching 1,510, Option flattening 1,522, a separate optional
reader 1,490 and transposition 1,475. Their output IDs all agree.

## Independent placement

[census.py](census.py) extracts the native FUNC, relocations and unwind
records from the saved ET_REL objects. It resolves the source Location
through the ABS64 reference in the defining compilation unit. Compiler
hash suffixes and anonymous label numbers are normalized for the record.
No code bytes are normalized. The earlier stand-in is checked using its
unplaced body and compiler fields alone. Each build must independently
resolve to the same ordered list of roles, types, offsets, addends and
destinations. The only writes to either body are signed little-endian
32-bit displacements `destination + addend - (start + offset)` at
compiler fields, all with addend −4.

[bindings.py](bindings.py) excludes the subject function from searches
for peer witnesses. It verifies registered target hashes and compares
prior compiler bodies outside their own relocation fields against other
indexed FDEs of the same length. A single match identifies each of the
point, key, prefix, decoder, projection, pair drop, vector drop, grow and
iterator constructor bodies. The point calls at `0x2698f67` and
`0x2698fc4` confirm the key and decoder. The key call at `0x26990e4`
confirms the prefix.

* Ten PLT32 fields use those direct peers, destructor selections below
  or the unique stub for the `_Unwind_Resume` JUMP_SLOT.
* Thirty GOTPCREL fields use unique GLOB_DAT entries for bcmp, memcmp
  and memcpy or RELATIVE entries for the corresponding compiler helper,
  allocator or RocksDB peer.
* One PC32 field names a RocksDB iterator Location. The compiler and
  target share the source suffix, line 109 and column 51. Their path
  prefixes differ. Three target records have that same path and position.
  The disjoint iterator constructor's LEA at `0x2a0db14`, immediately
  before its unwrap failure, selects `0x64301c0`.

Five copies each fit the raw cursor and ReadOptions destructor bodies.
The constructor's call at `0x2a0db2b` selects ReadOptions at `0x2437f20`.
For the raw cursor, the native scan uses a local section reference.
Only `0x26ac0f0` sits between the unique archive vector and pair drops.
It is also the only candidate without a separate incoming E8 or E9 at
an instruction boundary in a disjoint indexed FDE. The other four have
2, 9, 5 and 9 such references. This selection is an inference about
grouping and callers. The final byte comparison checks its prediction.
The search cannot exclude indirect calls or establish the original Rust
thread-mode type.

The CIE at `0x103d604` and FDE agree after checking the personality slot,
CIE, function and exception-table pointers. The 100-byte LSDA at
`0x22c9c0` agrees exactly, including all 15 call-site groups and landing
pads. Controls reject truncation, both one-byte shifts, a bit change at
every byte, each altered field destination, all ten alternate duplicate
bindings, each retargeted branch, a CFI advance change and a landing-pad
change.

## What the scan retains

The [prior scan](../RE-009-i3910-archive-scan/) established bounds,
projected numbers, allocation checks and cleanup. The
[pair drop](../RE-009-i3910-archive-pair-drop/) constrains pair layout.
On success `0x269838c` copies 0x3d8 bytes, then `0x26983a7` stores the
key height at stack offset 0x110 and `0x26983af` stores the first row
word at 0x118. Insertion at `0x26983ea` copies the entire 0x3e8-byte
pair. The [projection](../RE-009-i3910-archive-projection/) at
`0x231bc30` discards the first word.

[replay.py](replay.py) rebases the compiler result at `0x10000000` in
the offline x86 interpreter. Both versions use the same #115 helpers
and hooks. The decoder hook supplies patterned 992-byte rows or errors
with tags 0 through 4. Checks compare all bytes before and after
projection, key and value reads, decoder admission, cursor movement
and cleanup, frees and live allocations. The original 1,452 queries
agree, covering 1,440 pairs and 906 dropped errors. Another 32 queries
cover 2,828 pairs, both directions, growth boundaries and suffix widths
1..32, 48, 64, 255, 256 and 1,024. A sorted forward Seek starts after
the bare prefix. The reverse lower bound also excludes it. A deliberately
faulty forward Seek reaches the empty arm once and skips the row without
decoding it. Both versions reach 269 distinct scan instructions.

All ten interpreter mutants are rejected. Changing the byte order or
shortening the row copy leaves projected IDs unchanged while damaging
pair bytes. The interpreter hooks RocksDB and the decoder. The native
probe uses both real implementations but checks only projected IDs.
No captured program was executed or unwind triggered. This packet
establishes one placed function. Original source spelling, transitive
helper identity, runtime equivalence on other data and complete Storage
identity remain open.

## Reproduce

Run from the repository root with the pinned artifact and Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. The native run additionally needs
Linux x86-64, rustc and cargo 1.95.0, a C++ toolchain and libclang.
Use a fresh directory for the native run.

```sh
p=research/work-items/RE-009-i3910-archive-scan-match
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/replay.py"
CARGO_BUILD_JOBS=1 bash "$p/rebuild.sh" work/archive-scan-fresh
```
