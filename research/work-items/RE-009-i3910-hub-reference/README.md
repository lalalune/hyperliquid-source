# RE-009 #3910 · Immediate references of the hub builders and EVM open path

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The analysis reads the captured node and link outputs as ELF data. Neither the
captured node nor the reconstructed executables ran.

The question is whether four previously placed Storage callers can be linked
against code, constants, imports and locations that agree with their #115
destinations. Addresses are ELF virtual addresses and offsets are decimal.

## Result

The original [reference audit](../RE-009-i3910-storage-reference-check/) accepts
142 of 163 fields. These links preserve all 142 and add four code matches and
five calibrated Rust caller locations. Both EVM open functions satisfy the
audit together in one executable. The two hub functions remain incomplete.

| Start | Inferred role | Bytes | Raw object equal | Raw ELF equal | Prior accepted | Accepted here |
|---|---|---:|---:|---:|---:|---:|
| `0x38b3ad0` | EVM hub builder | 1,212 | 1,024 | 1,021 | 40/49 | 43/49 |
| `0x44699c0` | EVM path guard | 536 | 437 | 438 | 24/25 | 25/25 |
| `0x4524660` | EVM shard open | 1,147 | 972 | 969 | 42/45 | 45/45 |
| `0x4e33ef0` | Core hub builder | 949 | 778 | 780 | 36/44 | 38/44 |
| **Total** | | **3,844** | **3,211** | **3,208** | **142/163** | **151/163** |

The selected links yield 69 code, 29 data, 38 symbol, 15 location, 7 writable
cell and 5 other fields. Inserting just these four complete records into a
private copy of the 97-window historical audit brings the all-reference
result from 22 windows and 4,142 bytes to 24 windows and 5,825 bytes.
This figure excludes sibling follow-ups. No registry or gate changes here.

## What the new references identify

- Both hub builders, at offsets 162 and 238 respectively, reach the 210-byte
  directory helper at `0x15020f0`. The original links disagree at bytes 105,
  108 and 109 of that helper. They compare a byte to zero and branch on
  inequality. The node and selected links compare a dword to one and branch
  on equality. The model uses the parent match and observable error users
  from the [parent probe](../RE-009-node115-checkpoint-parent/parent.rs)
  with LLVM's two-entry PHI folding threshold set to zero for the owner and
  hub binary.
- EVM hub offset 1,120 reaches a 246-byte `ArcInner` destructor at
  `0x38ea850`. Allocating the EVM hub in the same handles library as the
  core hub gives this body. The old local allocation yields a 41-byte body.
- EVM open offset 547 reaches the 5,661-byte RocksDB `open_cf` at
  `0x3d5ed10`. The original eight-unit build differs at bytes 581 and
  4,914. Both sites load the value at stack offset 32 where #115 takes
  its address. The four-unit build also instantiates the family name to
  index map from the [family probe](../RE-009-node115-open-family-cleanup/open.rs)
  with an opaque empty vector. Its two callers and this callee all agree
  outside their compiler relocation fields. The additional map user models
  compiler context and makes no claim that the actual open path builds an
  empty map.

The five location matches are explicitly calibrated from historical
observations. The two directory unwraps use `db/src/db_hub.rs` at line 25,
column 38. The guard panic uses `db/src/db_home.rs` at 85, 13. The DB unwrap
and owner index use `db/src/rocks_db.rs` at 58, 49 and
`db/src/owned_db_home.rs` at 72, 37. Real Rust expressions in included source
files produce the locations. Shifting each file by one line reproduces all
five `position` mismatches and preserves the other 158 field records.
These coordinates, compiler flags and module boundaries are model choices.
The original Rust source layout remains unknown.

## Remaining differences

| Start and offset | Node destination | Linked evidence |
|---|---|---|
| `0x38b3ad0` +107 | `0x646ea90` | The four String writer table methods agree in shape. The two write methods reach a 127-byte reserve helper where #115 reaches 142 bytes at `0x43bd910`. The separately linked guard at +71 does reach matching 142-byte code. |
| `0x38b3ad0` +282 | `0x37befd0` | Iterator map fold is 250 bytes against 335. The node reserves 200 stack bytes and the probe reserves 104. |
| `0x38b3ad0` +1,011 | `0x36e4490` | Stable driftsort is 302 bytes against 298. |
| `0x4e33ef0` +302 | `0x5165970` | The tree map collector is 369 bytes against 370. At +311 the probe calls directly and the node calls through the GOT. |
| `0x4e33ef0` +898 | `0x4e523b0` | The core hub destructor is 246 bytes against 46. The shorter node path tail-jumps at +41. |

Six other fields address the inferred build mode at `0x64f01c0` with
offsets 0 and 24. One addresses the inferred static configuration at
`0x64f06c0`. Their linked symbols and writable sections are checked.
Runtime contents, initialization and equivalence are unresolved.

## Evidence and controls

`capture.py` uses each executable's actual post-ThinLTO Rust objects, retained
`.rela.text`, FDE extents, GOT, symbols and linked data. The original audit
classifies each reference from the corresponding objects. The temporary
operand overlay used by that audit is discarded. The linked operands come
from the actual executables. The four object bodies agree in all 3,192 bytes
outside the 163 four-byte compiler fields. Method tables mask their relocated
eight-byte pointers when comparing literal bytes. Their destinations are
checked separately. Three caller unwind comparisons are equal. The guard
differs in padding only. All four linked unwind records match their compiler
objects.

`replay.py` decodes every operand again from the earlier
[owned](../RE-009-i3910-owned-placement/) and
[wave two](../RE-009-i3910-storage-relocations-wave2/) placements. Those
earlier bytes compare equal at all 3,844 positions without a mask. This is
a consistency check on existing evidence. No new placement or whole-ELF
identity follows from it.

The unchanged historical checker accepts all four complete records. The
replay checks the original and merged audits with their eleven corruption
controls, rejects 163 changed linked operands, 489 changed records and nine
attempts to relabel original discrepancies as matches. The legacy checker
also trusts the original pointer and callee searches for some verdicts.
It accepts 69 code downgrades, 13 pointer-table downgrades and one false
promotion of the EVM writer table. The replay records all 83 cases and
independently refutes that promotion by following both reserve calls.
Rebuilding runs the full original reference search again.

## Reproduce

From the repository root with the pinned node present, run the static replay.

```sh
p=research/work-items/RE-009-i3910-hub-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" --archives
```

For the complete Linux build use Rust 1.95.0, a populated offline Cargo
cache, the native RocksDB prerequisites and a **new** scratch directory.
`NATIVE_LIB_DIR` can point to a previously built checkpoint crate's directory
containing both `librocksdb.a` and `libsnappy.a`. The recorded run used cached
archives whose hashes appear in `build.log`. Without this setting the script
first builds those archives with the checkpoint manifest.

```sh
bash "$p/build.sh" "$PWD/work/i3910-hub-reference"
```

`project.py` copies the four original probe packages into private trees.
Cargo metadata resolves the vendored shlex path in each private lockfile
before the locked, single-job release builds. `wrapper.sh` remaps the
RocksDB source root to `./z_vendor/rocksdb`. Existing workspace wrappers keep
branch weights 8,192 for `evm_cache` and 1,024 for `hub_handles` in the core
build. The selected and shifted EVM open package uses four codegen units and
the EVM hub package keeps five. Each case links three executables. No test
uses a native stub or runs the probe binaries.

`captures.json.gz` holds the original, selected and shifted compiler and link
records, including raw caller bytes, helper comparisons, symbols, positions
and unwind information. `records.json` is the four-row compatible selection.
`comparison.json` preserves raw comparison offsets, field bindings, input
digests, historical ambiguity and rejected differences. `build.log` and
`replay.log` record the clean Linux run and static replay with scratch path
prefixes replaced by `$WORK`. The first nine links and their comparison
log are retained as `initial.json.gz` and `initial.log`. That first command
reached the final replay before the script had been staged. Once present,
the replay passed against those captures. The second complete build then
compared its nine links to the first, followed by the recording step
(`record.log`) and static replay. All 18 capture hashes and the
two comparison hashes are checked with `--archives`. The fresh core link
has 780 equal raw bytes against 778 in the initial run. Compiler object,
unwind and field comparisons agree across both builds. Linked addresses,
raw ELF and capture hashes can vary with paths.

