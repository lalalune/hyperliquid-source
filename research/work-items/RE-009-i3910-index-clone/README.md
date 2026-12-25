# RE-009 #3910 · Placing the archive index clone at 0x232ae70

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. Static comparison only.

## Result

The existing `node115-storage-archive-index-clone-232ae70` registration
covers `0x232ae70..0x232b06b`. Its Rust object matches **455 of 507 bytes**
before placement. Resolving the 13 four-byte compiler relocations independently
gives **507 of 507** with no masks. [placed.bin](placed.bin) starts at offset
zero and has SHA-256
`b32a47e480ab4af45020e8b31d16ba672b2c4f48c2d6ffe584d291049f2c3fdc`.
The previous [clone packet](../RE-009-node115-archive-index-clone/) checked
the observed operands. This replay takes only its unplaced `rebuilt.bin`
as code input. It never imports the previous target destinations.

The implementation is the derived clone of the three 40-byte tables in
[src/node115-db/archive-block/index.rs](../../../src/node115-db/archive-block/index.rs).
The 471-byte caller at `0x2a06530` reserves 264 stack bytes and passes
`rsp+0x90` to a direct call at `0x2a0654c`. This leaves 120 bytes for the
result. The compiled clone copies three prefixes, increments each Arc
strong count, and preserves the kind byte in each table. Its sibling
`projection::readers` takes the tables from noncontiguous routes and is
30 bytes longer. The original negative control confirms that substituting
the clone for the projection fails.

## How the addresses were predicted

[extract.py](extract.py) reads retained Rust ELF objects without a node
image. It checks each complete STT_FUNC, relocation symbol, addend,
section size and unwind relationship. [object.json](object.json) retains
the resulting records and both witness templates. [verify.py](verify.py)
replaces the entire clone body and its complete FDE first with `cc` and
then `90`. Both passes must make identical predictions before comparing
the withheld data. [comparison.json](comparison.json) records each field,
its disjoint witness and the resulting full frames.

| Offsets in clone | Binding | Independent evidence |
| --- | --- | --- |
| `25 95 106` | malloc through `0x64df480` | Unique RELATIVE to registered jemalloc `0x6355830` |
| `40 b0 121` | memcpy through `0x64df508` | GLOB_DAT with dynamic name `memcpy` |
| `1af 1bd 1cd` | raw_vec allocation error through `0x64df498` | Unique RELATIVE to `0x141e264` |
| `1dc 1e9` | Table drop `0x22fc9b0` | Two calls from the unique projection |
| `1f1` | _Unwind_Resume at `0x63f0a50` | Named JUMP_SLOT and its sole PLT stub |
| `1f7` | panic_in_cleanup through `0x64df4c0` | Unique RELATIVE to `0x1680cab` |

Offsets are hexadecimal. Each computed field is the symbol or slot
address plus the object's addend of −4, less the field address. All
13 destinations also agree with operands for the same exact symbols
in a disjoint projection found by searching .text with only the
projection's own compiler relocation fields omitted.

The Table destructor illustrates why a lone match is insufficient. Eight
50-byte templates survive even after placing both GOT references to
`_rjem_sdallocx` and database Arc release. The 537-byte projection has a
single template hit at `0x232e7d0`. Both cleanup fields there, at
`0x232e9ca` and `0x232e9d7`, resolve to the same member of those eight.
Placing all fields in that projection verifies its entire body. The
verifier also checks the full projection and destructor unwind frames.

## Exception paths and controls

The header gives the clone FDE location `0x10f8fb4`. The compiler's
32-byte CIE matches uniquely at `0x103d604` after binding the indirect
personality through `0x64efa28` to `0x5cad7b0`. The full 40-byte LSDA
matches uniquely at `0x2108b8`. Placing those references and the PC
in the 76-byte FDE reproduces all bytes including the 507-byte extent
and CFI. The five decoded call-site intervals include the second and
third allocation failures, with landing offsets `+0x1e2` and `+0x1d3`.
The latter drops the second table before joining first-table cleanup.
An unwind inside either drop instead reaches `+0x1f5` and the
panic-in-cleanup call.

Controls reject both text shifts, a shifted LSDA, 655 individual byte
changes across body, FDE, CIE and LSDA, wrong bindings for all 13 fields,
and retargeting both drop calls to each of the seven real alternatives.
The tests establish a single registered code interval. The caller, drops,
library bodies, exception records and sibling are witnesses with no new
coverage claimed. No full Storage, runtime or whole-ELF equivalence follows.

## Reproduction

Run from the repository root. Static replay requires Python 3.10 or newer.
The optional rebuild uses Linux x86-64 rustc and cargo 1.95.0, pyelftools
0.33, libclang 18 and an offline cache of the locked crates.

```sh
p=research/work-items/RE-009-i3910-index-clone
python3 -B -O "$p/verify.py"
bash "$p/rebuild.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) preserves the cache and lock errors plus
build and comparison results from Boat 11. The three missing serde
1.0.228 packages came from the existing local Cargo cache with checksums
verified against the lock. A compatibility build used the previous
`node115-db` dependencies. The current path inputs were then checked
against `3ec973d625a1aced38545d4d46000651ed099323`. The original
clone probe lock predates the new vendored shlex 1.3.0 path dependency.
The rebuild copies the probe, adds the single path dependency with
offline Cargo resolution in scratch, checks the resulting lock digest
and runs the existing locked build there. No imported lock is changed.
Only final Rust symbol hash suffixes may vary in extraction checks.
The object code, addends, relocations and exception records are compared
without byte normalization. The bindings-only RocksDB probe has unresolved
native symbols. Neither it nor the captured node was executed.
