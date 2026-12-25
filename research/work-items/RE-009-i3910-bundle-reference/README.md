# RE-009 #3910 · Core home guard references at 0x5a007c0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope is the single 825-byte function `0x5a007c0..0x5a00af9` (exclusive
end). The baseline is the [reference audit](../RE-009-i3910-storage-reference-check/)
at commit `5a8dd2bcae9754ab69a95107be844da4539a318b`.

**All seven reference differences are corrected in the rebuilt projection.**
The unchanged reference classifier accepts 37 of 38 fields. It keeps one
writable static in its separate `cell` class. The [static comparison](comparison.json)
also predicts all 38 displacements without the guard, its FDE or its
exception table. No registry, catalogue or full-scope gate is changed.

| Guard field | Earlier projection | Rebuilt projection | #115 referent |
|---|---|---|---|
| +0x5a, +0x95, +0x102 | Same vtable header, unconfirmed methods | String as fmt::Write, four checked methods | 0x64b80b8 |
| +0x143, +0x1c9 | 81-byte stand-in | 2,437-byte `<&str as Pattern>::is_contained_in` | 0x59dbff0 |
| +0x2bf | `db_home contains db_bundle {}` | `db_home contains db_bundle in path: {}` | 0x44dbf5 |
| +0x2c6 | app/src/main.rs, line 34, column 13 | db/src/db_home.rs, line 85, column 13 | 0x64b7e90 |
| +0x33 | GLOBAL_HOME cell | STATIC_CONFIG, initial file state checked | GOT 0x64e0918 → 0x64f06c0 |

[prior.json](prior.json) retains the previous row, input digests and
Wave 2 source identity. [review.json](review.json) is a single replacement
reference record for inspection. The previous 11 code, 9 data, 7 symbol,
3 location, 6 other, 1 position and 1 cell results become **13 code,
13 data, 7 symbol, 4 location and 1 cell**. These are field counts.
The reference audit's stricter all-fields criterion still excludes the
window because of the cell.

The existing registry entry `node115-fp-w6-storage-5a007c0` uses
[Wave 2](../RE-009-i3910-storage-relocations-wave2/) at byte offset 2452.
There is no row starting here in the AGY placement list at this pin.
[placed.bin](placed.bin) reproduces that same already-counted result.
No additional code or data coverage is credited.

## What the guard checks

The [Rust projection](../RE-009-node115-db-shard-guards/roots.rs) renders
a default or custom home and the two core shard names. Exchange is tested
first, then Rpc. The pattern argument is the rendered shard and the
haystack is the rendered home. A case-sensitive substring suffices, including
a match inside a longer component. Both nonzero result branches reach
`0x5a00a53`. The panic receives a Debug argument for the offending shard.
The template begins with 0x24 for the 36 literal bytes and ends with
0xc0, 0x00. The [listing](disassembly.txt) includes all 184 instructions.

[generate.py](generate.py) copies the existing probe into a temporary
`db/src/db_home.rs`, preserving the real `path.contains(&shard.to_string())`
expression, `RocksDbShard`, `CoreHome`, default config access and corrected
panic text. Fifty leading newlines put the core panic on line 85.
This is an explicit source-coordinate reconstruction. A separate EVM call
references the same filename, line and column. The rest of the original file layout
remains unknown. The earlier
`logic-3` evidence and the shared Rust sources remain unchanged.

## Independent reference checks

[extract_bundle.py](extract_bundle.py) reads actual ELF sections and RELAs
from post-ThinLTO objects without opening the node.
[verify_bundle.py](verify_bundle.py) computes the placements twice on
copies filled with 0x00 and 0xcc over the full guard, 84-byte FDE and
56-byte exception section. All predictions have to agree. The scanner
rejects reads of intersecting functions. The known start and frame directory
remain available. Only after both predictions does the verifier read the
old scores, the new reference classifier output or the existing linked body.
These retrospective checks use a known layout and previously published
addresses.

* **String methods.** Three separate functions at `0x59f73d0`,
  `0x5a11d90` and `0x5a124d0` use the same writer and formatting-failure
  references. Forty-four vtables have compatible shape and method bodies.
  The shared address selects `0x64b80b8`. The drop, write_str, write_char
  and write_fmt slots at +0, +24, +32 and +40 point to `0x5a4b8d0`,
  `0x59dbf00`, `0x59dbdf0` and `0x4f2cdb0`. The latter uses a second
  table at `0x649f870`. Both method groups agree with the compiler bodies
  after linking the methods to the shared reserve at `0x5963a10` and
  growth helper at `0x5963650`. Both allocator paths are checked through
  the registered symbols. Identical raw pointer placeholders alone would
  not establish any of this.
* **Pattern and Location.** Two full predicate bodies match the unlinked
  form. The EVM guard calls `0x43cd5b0`. The other instance is nearest
  to both the core guard and the disjoint String writer. All 25 fields
  of that predicate are checked using imports, registered sysroot calls,
  five matching pattern.rs locations nearest the writer and the nearby
  241-byte SIMD helper. The two guard calls share that exact specialization.
  The guard template occurs once. Two panic Location records match.
  The EVM call independently identifies `0x648b960`. The copy nearest
  the core writer is `0x64b7e90`.
* **Cell boundary.** Two directory helpers, two routers and the core
  constructor use the same slot. The ELF has a single initial RELATIVE
  pointer to the matched initializer `0x17785f0`. The full 88 bytes of
  the compiled static agree in .data with initial state 3 at +80. The
  383-byte initializer matches after placing all its operands, including
  the 253-byte home helper, 421-byte selected-directory helper and
  429-byte config reader. Each of the three has a unique matching body
  outside its own relocation fields. The initializer copies the selected
  String into +24, the offset used by the guard. This establishes the
  on-disk relationship. Environment values, initialization at runtime,
  filesystem outcomes and contents after initialization remain unknown.
* **Extent and alternatives.** The compiler matches 700/825 bytes raw
  and 673/673 outside its 20 PC32, 15 GOTPCREL and 3 PLT32 fields.
  Every field has a zero placeholder and addend −4. After calculating
  `S + A - P`, the result is 825/825 with no masks. The verifier checks
  125 disjoint operands in 33 functions, 18 supporting function comparisons
  and seven complete FDEs (400 bytes) with 92 exception-table bytes.
  Helper comparisons and metadata here are controls. The 43 alternate
  writers, other predicate, other Location, both single-byte displacement
  shifts per field, either truncation, either shifted extent and one
  low-bit mutation at each byte fail exact comparison. Proximity is a
  tested hypothesis for these specific copies.

## Negative builds and remaining limits

The initial profile had a 127-byte reserve instead of the observed 142
bytes. Four codegen units for storage-guards produce the 142-byte body.
The default global-constants fallback reader measured 282 bytes. The
existing node-json feature produces the observed 429-byte specialization.
The projection enables it on the fixture dependency and copies the
global-constants crate's patch list into the temporary workspace. The
[locked graph](Cargo.lock) uses that crate's vendored JSON dependencies
and node115-db's path copy of shlex. No shared manifests were edited.
The [build log](build.log) includes five existing shlex warnings.

[control.sh](control.sh) builds the stale text again and moves the panic
to line 84. It still produces **the identical 825 unlinked code bytes,
numeric field triples and all guard unwind bytes**. The
[negative review](negative-review.json) finds exactly the two expected
errors. [check_bundle.py](check_bundle.py) also rejects 11 corrupted
inputs including each vtable method addend, a swapped method, shifted
initializer and cell pointers, a Pattern code change and a bad lock state.
See [control results](controls.log) and [repeat build results](rebuild.log).

The classifier reads the actual operands to score references. It is
separate from the erased-code verifier. Neither tool uniquely determines
the original Rust types of folded copies. Full transitive dependency
equivalence, production link order, runtime behavior, Storage identity
and whole-node equivalence remain open.

## Offline reproduction

The [Linux replay](linux.log) used one low-priority job on an existing
x86-64 Boat host. It re-exported both clean builds and the negative
control, ran the pinned reference classifier with both native registry
shards and checked the full static comparison. The [registry replay](registry.log)
checks the 18 supporting sysroot and allocator records. Neither the
captured node nor an inspection link was executed.

Run from the root of the reference revision with this packet available
at `p`. [PINNED.sha256](PINNED.sha256) records the relevant original
files at that commit. The minimal static check uses Python and Capstone
5.0.7. Fresh compilation also requires the cached locked crates, Linux
x86-64 Rust 1.95.0, ar, a system linker, pyelftools 0.33 and NumPy.
The inspection links use an empty jemalloc archive and unresolved external
symbols. **Do not run these binaries.**

```sh
set -eu
p=research/work-items/RE-009-i3910-bundle-reference
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
sha256sum -c "$p/PINNED.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify_bundle.py" --registry
python3 -B "$p/check_bundle.py"

d=$(mktemp -d work/bundle-reference.XXXXXX)
for run in first second
do
    nice -n 17 bash "$p/build.sh" "$d/$run"
    python3 -B "$p/extract_bundle.py" "$d/$run/objects" >"$d/$run.json"
    python3 -B "$p/verify_bundle.py" --compiler "$d/$run.json" --registry
    python3 -B "$p/review.py" "$d/$run/objects" "$d/$run-review.json"
    cmp "$p/review.json" "$d/$run-review.json"
done
nice -n 17 bash "$p/control.sh" "$d/negative"
python3 -B "$p/review.py" "$d/negative/build/objects" "$d/negative-review.json"
cmp "$p/negative-review.json" "$d/negative-review.json"
python3 -B "$p/check_bundle.py" "$d/negative/control.json"
```

Both builds agreed on all 59 exported sections, numeric relocation
tuples and unwind records. The verifier requires a one-to-one renaming
of symbol and section labels. It allows Rust and LLVM hash suffixes,
anonymous label hashes and the generated ordinal of the relative shard
Debug switch table to vary. The second build changed 71 names and
produced the same independent predictions and classifier row.
