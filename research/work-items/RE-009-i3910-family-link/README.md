# RE-009 #3910 · RocksDB open_cf and column family cleanup

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The comparison uses the staged Storage tree based on
`1a44c5446b56342ae2f52e78b93bf332fdf78dd0`. It covers the six existing
`storage-family` dependency records that still had relocation masks.
The independent Rust inputs are the [open fixture](../RE-009-node115-open-family-cleanup/)
and its locked crates. The previous [Wave 4](../RE-009-i3910-storage-relocations-wave4/)
placements and the earlier 31-byte comparison are the baselines.

## Evidence

All six Rust bodies match after placing 156 compiler operands. This recovers
181 previously different bytes and removes 50 masks. All ranges use exclusive
ends. The five smaller helpers belong to rust-core.
The 5,661-byte entry belongs to vendored-crates.

| Entry | Role | ET_REL equal | Prior equal | Placed | Fields | Prior masks | FDE / LSDA bytes |
|---|---|---:|---:|---:|---:|---:|---:|
| 0x3d53fc0 | Optional block options | 27 | 27 | 31/31 | 1 | 1 | 20 / 0 |
| 0x3d5a400 | Descriptor drop | 157 | 172 | 192/192 | 9 | 5 | 60 / 36 |
| 0x3d5bb40 | Local descriptor Vec | 191 | 215 | 221/221 | 8 | 2 | 104 / 36 |
| 0x3d5ed10 | rocksdb 0.21.0 open_cf | 5,172 | 5,522 | 5,661/5,661 | 127 | 39 | 84 / 316 |
| 0x3d92f50 | Descriptor release | 32 | 40 | 44/44 | 3 | 1 | 28 / 0 |
| 0x3d95ba0 | Shared descriptor Vec | 189 | 213 | 221/221 | 8 | 2 | 104 / 36 |
| Total | | 5,768 | 6,189 | 6,370/6,370 | 156 | 50 | 400 / 424 |

[compiler.json](compiler.json) gives the unlinked code, symbol membership,
RELA tuples, constants and unwind sections. [comparison.json](comparison.json)
records both sets of differing offsets, prior masks, all bindings, profile
mismatches, alias candidates and 109 disjoint instruction fields.
[placed.bin](placed.bin) is the computed code in table order.
[disassembly.txt](disassembly.txt) includes all 1,476 instructions and selected
native and Rust witnesses. This is an offline non-UI comparison.

## Which database the EVM caller opens

At 0x4524660 the block-size setter stores 16,384 at +0x58. The caller
creates options, passes 1 to create-if-missing, sets a 134,217,728-byte
write buffer at +0x4a8, and installs a block-based table factory. At
0x452487f the caller clears R8D before the E8 at 0x4524882. In the
rebuilt specialization the absent name skips the 64-byte allocation.
The fold at 0x37bee70 tests the name pointer before constructing options.
On the successful directory path the empty count selects the call at
0x3d5f2c3. The native options pointer comes from Rust Options +0x20.

The two paths meet in a C++ overload. The following edges are from
fully decoded disjoint FDEs checked against [registered peers](peers.json).

* `rocksdb_open` at 0x5d33cb0 calls the Options overload at 0x5e65530.
  That overload constructs DBOptions and ColumnFamilyOptions, then copies
  a name from the C++ string at 0x65002a0. The relative entry at 0x63f36f0
  in `.init_array` names the initializer at 0x5d83f80. Its string construction
  passes that same object and the NUL-terminated `default` at 0x44371c.
  The overload calls 0x5e65470 at +3205.
* For nonempty input the Rust branch scans 64-byte descriptors and
  supplies the seven-byte name `default` if absent. The overlapping
  stores at 0x3d5f144 and 0x3d5f14b reproduce the name. The call at
  0x3d5f652 goes through 0x64e96d0 to `rocksdb_open_column_families`
  at 0x5d39590. It advances the names and options pointers by eight
  each, constructs the C++ descriptor and calls vector emplace at
  0x5d38140. That function advances the C++ vector end by 0x320 bytes.
  The wrapper calls the same 0x5e65470 at +399, then writes wrapper
  handles at an eight-byte stride on its success path.
* The common entry passes two stack flags and calls DBImpl::Open at
  0x5e62c50. Both C wrappers can reach SaveError at 0x5d2e0e0.
  These edges explain how the EVM empty-input path obtains a default
  family. The named-family branch is present in the generic function.
  There is no evidence here that the EVM caller supplies extra families.

## Placement method and limits

[verify_family_link.py](verify_family_link.py) verifies the target digest
and overwrites **all six** code ranges before selecting any operand. It
repeats with 0x00 and 0xcc and requires identical predictions and witness
records. Old comparisons are consulted after both predictions. The
investigation used earlier observations to select the candidate families
and layout rules. The final comparisons test these rules on the erased
ranges. They do not establish the original linker order in general.

1. Complete Rust STT_FUNC extents are paired with ELF FDEs. Matching
   size, CFI shape and exception bytes select a single 5,661-byte
   open and a single 192-byte descriptor. A disjoint call confirms
   the former. For nonunique shapes, use the nearest compatible entry
   to the open for local code and to the OptionsMustOutliveDB cleanup
   at 0x3d92480 for the other compiler unit. This separates the two
   221-byte copies despite identical compiler bodies. The complete
   post-placement CIE, FDE and LSDA comparisons include padding.
2. Non-relocation bytes of the probe select unique fold, path, name
   and handle builders. Two [receipt opens](../RE-009-i3910-receipt-open/)
   also call the handle builder. Disjoint cleanup calls select the
   environment and cache Arc slots. Their inner calls resolve to the
   native environment and cache destructors. The C imports are derived
   from GLOB_DAT records and the unwind stub from its PLT import.
3. Three probe helpers differ. The 643-byte collector matches another
   unit at 0x5b9ae60 whose option destructor differs. The 639-byte
   alternative at 0x3dc2360 calls the selected destructor twice and
   consumes 64-byte descriptors to produce 32-byte lifetime records.
   The 688-byte insert has a 418-byte counterpart at 0x3901200. Both
   use a 24-byte key stride, value offset 0x110, node length at 0x16a
   and child offset 0x170. The emitted 938-byte dying_next also differs
   outside relocations. Two sibling calls identify 0x3905a40 and both
   iterator calls in its map destructor agree. For these three roles
   the verifier compares other registered compiler templates. The
   generic source types and the causes of all three differences remain
   open. None of these helper bytes contribute to the six scores.
4. The 64-byte growth specialization has 15 GOT aliases. Only one
   lacks a remaining direct RIP-relative FF 15 or FF 25 witness under
   the erasure. That slot, 0x64e96c8, precedes the unique family-open
   slot by eight bytes. This is a layout inference. The three copies
   of the null-database literal are disambiguated by the adjacent
   unaligned null-handle section in compiler order. The panic text and
   source Location are also referenced from the disjoint fold.
5. PC32, PLT32 and GOTPCREL use signed little-endian `S + A - P`.
   Literal addends 10, 23 and 12 resolve to offsets 14, 27 and 16.
   All 5,746 non-field bytes already match. Capstone checks every
   external E8/E9 and RIP-relative field. Tests reject 6,370 individual
   low-bit flips, 156 single-field shifts, 194 alternative bindings,
   both window shifts and both truncations for each function. The
   same byte corruption checks apply to unwind and data records.

## Unwind and data

The [earlier unwind sweep](../RE-002-i11364-unwind-sweep-storage/results.tsv)
recorded a padding difference at 0x3d5ed10. The original four-codegen-unit
configuration emits an 88-byte FDE with four extra DW_CFA_nop bytes.
Changing the fixture package to five units emits the 84-byte FDE directly.
The text and LSDA for the open agree across both settings. The verifier
places the CIE back-reference, initial PC, LSDA displacement where present
and indirect personality displacement. All 400 FDE bytes, 424 exception
bytes and two shared CIEs totaling 56 bytes agree at the observed metadata
addresses. The personality slot resolves to 0x5cad7b0. This experiment
does not identify the upstream codegen-unit count.

[data.bin](data.bin) supplies ten file-backed records totaling 731 bytes.
Four are the open and descriptor FDEs and exception sections. The other
six are the directory format string, three error literals, the 63-byte
db_options.rs filename and the 24-byte panic Location at line 3065,
column 13. The compiler initially encoded a 96-byte filename. The
[remapped build](remap.log) uses the vendor directory independently
visible in db.rs and db_iterator.rs. [location.json](location.json)
preserves the emitted name and object. The verifier checks the zero
pointer word and the RELATIVE addend 0x43f772, and rejects a shifted
addend. Shared CIEs, the C++ default literal and earlier registered
unwind records are excluded from these ten records.

## Offline reproduction

[The Linux replay](validation.log) exported the four- and five-unit
objects side by side, checked that the remap preserved the raw code,
unwind bytes and numeric relocation tuples, and reproduced the comparison
hashes. The build used an existing container with an offline cache.
The four input checksums in the logs match this tree. The Linux static
replay used staged local verification modules and digest-checked copies
of the disjoint inputs. No native library implementation was linked
into the inspection binary.

Run from the repository root on Linux x86-64 with Rust 1.95.0, the
locked crates already cached, clang, ar, nm, Python, Capstone 5.0.7 and
pyelftools 0.33. Each build takes a fresh directory. Empty native archives
and an unresolved-symbol inspection link expose post-ThinLTO objects.
**Do not execute the inspection link.** Neither the captured executable
nor the Rust test program ran. These commands operate offline.

```sh
p=research/work-items/RE-009-i3910-family-link
d=$(mktemp -d work/family-link.XXXXXX)
bash "$p/build.sh" "$d/base"
python3 -B "$p/emit.py" "$d/base/objects" >"$d/base.json"
cmp "$p/compiler.json" "$d/base.json"
REMAP_ROCKSDB=1 bash "$p/build.sh" "$d/mapped"
python3 -B "$p/emit.py" "$d/mapped/objects" --location >"$d/loc.json"
cmp "$p/location.json" "$d/loc.json"
python3 -B "$p/verify_family_link.py" --compiler "$d/base.json" --registry
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[build.log](build.log) contains two clean single-job builds after the
first five-unit trial. [registry.log](registry.log) includes the
40 independent registry checks. The verifier follows recorded prior
candidates when a peer has since been placed. The unmapped comparison used a Cargo
registry path of 96 bytes through db_options.rs. Another cache location
can change that length and anonymous symbol hashes. The static replay
with the checked-in compiler excerpts needs no Cargo cache. These results concern selected dependency and data windows only.
The whole Storage component, runtime behavior, error injection, full
dependency closure, link layout and whole-ELF equivalence remain open.
