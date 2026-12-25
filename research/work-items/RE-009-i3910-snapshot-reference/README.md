# RE-009 #3910 snapshot converter and cleanup references

This packet checks six entries from the [Storage reference audit](../RE-009-i3910-storage-reference-check/README.md)
against Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node was read as an ELF file. Neither the node nor the linked probe was executed.

All 65 reference fields now pass the original `verify.check` with 29 code and
36 symbol matches. The six functions already have registered byte windows.
This result addresses 11 previously mismatched callees and adds no coverage credit.
The former records and all prior negative results stay in place.

| Function | Role in this model | Bytes | Raw object matches | Equal outside RELA | Fields | Placed matches |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `0x22b6070` | 208-byte output | 421 | 386 | 381 | 10 | 421 |
| `0x22b6220` | 200-byte output | 609 | 571 | 565 | 11 | 609 |
| `0x230af10` | Recursive record | 297 | 253 | 253 | 11 | 297 |
| `0x277fc00` | Body cleanup calling the primary record | 297 | 253 | 253 | 11 | 297 |
| `0x2ee7a10` | Recursive record, vector caller | 297 | 253 | 253 | 11 | 297 |
| `0x3d8fc80` | Recursive record, tagged caller | 297 | 253 | 253 | 11 | 297 |
| Total | | 2,218 | 1,969 | 1,958 | 65 | 2,218 |

## What changed

The [earlier conversion probe](../RE-009-i3910-storage-dec24-snapshot-convert/harness/conv.rs)
was adapted to use the repository's [recursive 168-byte record](../../../src/node115-db/src/snapshot.rs).
The 176-byte input body owns three strings and a vector of these records.
Its extra words stay opaque. The wider output adds eight bytes to a record.
In this build the generic map keeps the two conversions in the same codegen unit
as their caller. Additional vector users affect specialization and partitioning.
Large over-aligned reserve users keep both generic capacity helpers in the link.

* The wide converter's fields at offsets 339 and 388 now resolve to a 142-byte reserve
  helper and a 202-byte output vector cleanup. The prior referents were 117 and 194 bytes.
* The in-place converter's offset 527 now refers to a 143-byte prefix guard.
  The prior helper was 479 bytes.
* All four 297-byte cleanup bodies refer to compiled 297-byte record code at
  offsets 97 and 209. The old object used a 195-byte child at all eight sites.
  The primary record calls itself. The body cleanup calls the primary record.
  Distinguishing them requires using symbol identity before stripping LLVM suffixes.

`capture.py` builds a Rust probe with rustc 1.95.0, edition 2021, optimization 3,
overflow checks, v0 symbols, ThinLTO and three application codegen units.
It links a fresh static archive from the pinned vendored jemalloc sources through
the [existing allocator shim](../RE-009-i3910-storage-dec24-file-line-count/harness/jem_shim.rs).
`native.sh` checks all 480 vendored files against their pinned checksum index.
No unresolved-symbol override is used. Two independent clean builds have identical
normalized 12-definition graphs. The linker retains all 88 relocation entries
checked against these definitions, including local targets converted to section
symbols plus adjusted addends. LLVM suffixes and whole object hashes vary across builds.
`capture.log` keeps those raw values. The build scripts record the flags and the
comparison file pins input hashes. The native archive SHA is logged per run.
The full archive digest varied across scratch builds. Exact reproduction
here concerns the normalized application graph and the held bytes.

## Independent placement and boundaries

The prediction uses raw application object sections and symbolic references in
`compiler.json`. Only four-byte x86-64 PLT32 and GOTPCREL fields with addend
−4 are filled. The resulting bytes in `placed.bin` are compared without a mask.
`comparison.json` preserves the pre-placement difference offsets, all candidate
sets, incoming call sites, symbol bindings and unmasked result hashes.

`replay.py` replaces all six bodies simultaneously with two different fills
and excludes their FDE entries. The predictor gets no unwind bytes, exception
tables, old record file or target field values. It receives disjoint code and
extents, dynamic names, relocations, PLT and GOT bounds. Both passes must emit
identical bytes and reference rows before any held comparison.

* Four 2,099-byte workers each call a converter at three sites. Their cleanup
  functions expose the 208 and 200 strides independently. The wide workers
  also select one of eight candidate output helpers.
* Unique compiled shapes identify the fold, prefix guard and destination guard.
  Calls from the fold select the input iterator cleanup. The two guard paths,
  the iterator cleanup and the worker output cleanups identify the body and
  primary record entry points. A 119-byte vector caller and a 1,045-byte
  tagged caller identify the two additional copies using 168-byte strides.
* Two disjoint 367-byte serializers call the same reserve helper at offset
  `0x139`, selecting one of 35 shape matches. Its call at `0x5f` selects
  one of 37 growth helpers. The attribution assumes this converter shares
  that local reserve instance. The unmasked comparison tests the choice.
* Dynamic relocations select the imported memcpy slot and the unwind resume
  PLT stub. The allocator targets are checked against previously
  [linked jemalloc code](../RE-002-node115-jemalloc-source-link/README.md)
  and unique GOT slots. The two Rust error helpers are selected by their
  sysroot size, masked bytes and unique GOT bindings. Their internal relocation
  fields remain excluded from those identity checks.

Seven supporting functions totaling 1,516 bytes agree after placement.
Some of these supply edges to other helpers, so these are separate consistency
checks. The primary record and the body have identical unlinked code bytes.
The probe's second record specialization and the body use distinct addresses
but have identical fields and both call the primary record. Disjoint callers
in #115 bind those latter two roles to one address. The evidence does not
identify the original linking mechanism or establish a unique source type.
The callback implementations, full unwind identity, serialization semantics
and whole node link remain open.

## Controls

Changing only the reserve user to a small aligned type recovers a 129-byte
reserve and fails the wide converter. Using a large byte-aligned array passes
the six immediate rows but produces a 206-byte growth helper, which fails the
233-byte downstream check. Moving the driver to the outer module, removing
the extra vector users, removing the capacity and iterator users or selecting
six codegen units each leaves only the four cleanup rows qualified.
Removing the explicit enum representation reproduces all twelve normalized
definitions in this build. It is a positive ambiguity control.

The static replay rejects 2,218 single-byte mutations, 65 one-byte operand
shifts, 75 alternative call bindings, 260 damaged record variants and all
11 attempts to change the earlier class without changing the compiled referent.
The original audit and an in-memory six-row substitution both pass all
11 existing damage controls. For this substitution alone the number of rows
with all fields equal goes from 22 of 97 (4,142 bytes) to 28 of 97 (6,360 bytes).
Other reference classes and rows remain unchanged.

## Reproduction

From the repository root, with the pinned artifact available and the repository's
Python dependencies installed, run the offline replay and checksum verification.

```sh
d=research/work-items/RE-009-i3910-snapshot-reference
python3 -B "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

To repeat the two builds, seven alternatives and the original reference checks
on x86-64 Linux, use the installed Rust 1.95.0 toolchain, gcc-13, GNU make,
pyelftools, Capstone and NumPy. The scratch parent must be writable.

```sh
d=research/work-items/RE-009-i3910-snapshot-reference
tmp=$(mktemp -d)
export CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
bash "$d/native.sh" "$tmp/native"
python3 -B "$d/capture.py" "$tmp/native/lib/libjemalloc_pic.a"
python3 -B "$d/replay.py"
```

`capture.py --quick` repeats only the clean build. `replay.py --subset` skips
the two 97-row audits. Both scripts compare saved outputs by default.
`records.json` contains only the six replacement rows in the existing verifier's
schema. The original 97-row audit remains byte-for-byte unchanged.

