# RE-009 / #3910 · Numeric path, name and diagnostic helpers

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static artifact reads and offline Rust fixtures. No captured program ran.

## Result

Five existing Foundation windows serve Storage. The incoming sites in
[prediction.json](prediction.json) include three Storage scans calling
the numeric path helper, three owned diagnostic calls from `0x25d3f20`
and the command cleanup, formatter and name calls from `0x1535fd0`.
[previous.json](previous.json) freezes the pending owners at workspace
base `a0f078a4c5e002326e0258e0bcdb8ca86e56c232`. [proposal.py](proposal.py)
preserves their IDs, components, dependency classes and complete earlier
candidates. The proposals add no code interval.

| Start | Function | Bytes | ET_REL equal | Prior equal | Placed equal | Fields placed | Newly placed |
|---|---|---:|---:|---:|---:|---:|---:|
| `0x15623e0` | Numeric paths | 641 | 578 | 614 | 641 | 16 / 16 | 7 |
| `0x2a02000` | Owned String diagnostic | 110 | 97 | 105 | 110 | 4 / 4 | 2 |
| `0x153dd10` | Format diagnostic | 58 | 46 | 46 | 58 | 3 / 3 | 3 |
| `0x1538460` | Drop Command | 699 | 595 | 687 | 697 | 27 / 28 | 4 |
| `0x1501360` | UTC and u32 name | 912 | 808 | 808 | 912 | 26 / 26 | 26 |
| Total | | 2,420 | 2,124 | 2,260 | 2,418 | 76 / 77 | 42 |

Raw equality improves by 158 bytes. Masking drops from 172 bytes to
4 bytes. Only two bytes differ within the remaining four-byte PLT32 at
Command +580. All 2,416 unmasked bytes agree. [comparison.json](comparison.json)
holds both the exact per-byte differences and the three comparison
stages. [placed.bin](placed.bin) contains complete, independently linked
compiler bodies in table order. Its unpredicted field remains zero.

## What the helpers do

The Storage scan instructions at `0x25d410d`, `0x4468ff1` and `0x59ffc1d`
use slot `0x64e1208`. [The Rust implementation](../../../src/node115-base/src/numeric_paths.rs)
matches the parser edge at `0x1568570` and the rebuilt collector. The
input is a set of strings. A slash after the base and an optional literal
suffix must match before parsing. A trailing slash on the base trips the
assertion even on an empty set. ASCII plus and leading zeros are allowed,
negative names and overflow are discarded, and distinct spellings survive
as repeated canonical names. Sorting uses numeric order. [cases.rs](cases.rs)
tests lexical, overflow, duplicate, assertion and sort boundaries including
20 and 21 values in both compiler partitions. These ten runs passed.
No new path parsing change was needed.

The timestamp label on `0x2a02000` identified a particular historical
use. Its actual scope is a shared `anyhow::Error::msg(String)` with 19
observed call sites. The adjacent format bridge calls a separate
pair accepting String and borrowed str. The drop function releases
a `std::process::Command`, including environment, vector and descriptor
cleanup. This evidence says nothing about command execution outcomes.

The name function first draws a u32, reads a UTC timestamp and formats
the date and decimal word joined by an underscore. It replaces spaces
with underscores. [The separate clock correction](../RE-009-i3910-clock37/)
describes the failure bounds and callback order of the Storage default.
Its explicitly supplied signed formatter remains separate. This packet
binds the compiler references for the native name function. It assigns
no live TLS value, random sequence, clock reading or external process state.

## Prediction with all five windows withheld

[objects.py](objects.py) extracts whole STT_FUNC sections, zero RELA slots,
referenced data, compiler CIE, FDE and exception bytes. It checks symbol
identity before normalizing rustc and LLVM hash suffixes for reporting.
Both numeric-path partitions emit identical whole caller bytes and LSDA.
One partition finds the 859-byte collector and the other the 262-byte
renderer. No caller instructions are exchanged. [probe.rs](probe.rs)
retains the actual crate and standard library functions by address.
[objects.log](objects.log) gives the compiler object hashes.

[outside.py](outside.py) removes each aligned body, index row, FDE and
full gap between visible exception tables before the predictor uses
them. Visible preceding extents select the rows to skip. Compiler sizes
and flanking FDEs determine the gaps. [predict.py](predict.py) repeats
the complete calculation with two different fills. Both outputs must
match the frozen [prediction.json](prediction.json). The comparison
then opens the prior inputs, [direct class checks](records.json) and
target bytes. The five original compiler bodies match all earlier leaf
sources exactly. PC-relative fields use `S+A-P` and the three local-exec
TPOFF32 fields use the signed thread-pointer displacement plus addend.

* The path collector refers to a single iterator implementation. Only
  one of 38 tree destructors shares it at both required offsets. The
  renderer and fold select one of 44 Display callbacks. The standalone
  slash format at `0x449b0f` has a competing suffix at `0x446bc6` inside
  a referenced program for `://`. Among 18 `base/src/u.rs` locations only
  one loses its incoming reference. Its neighbors belong to the preceding
  and following functions. This selects `0x63fe468`, line 431, column 9.
* The reader at `0x1536720` calls both an owned message and a diagnostic
  builder at `0x1536a10`. Thirteen visible formatter instances and a
  second caller at `0x150d640` select the two callees `0x14cbdd0` and
  `0x14cbe40`. The other five visible String wrappers agree on the
  backtrace slot, allocator and unwind import. A separate full 412-byte
  capture at `0x5c8afb0` corroborates the slot. Seven of eight matching
  167-byte private constructors have single direct users. None has an
  address-taken dynamic relocation. The missing direct user selects
  `0x2a020b0` under this observed family pattern.
* The second complete Command copy and the matching compiler shapes
  resolve the two environment fields and the vector. The Rust sysroot
  path, line and column identify the CString slice check. Five matching
  boxed cleanup wrappers share the normal drain at `0x153deb0`. Three
  disjoint counterexamples defeat a rule picking the sole wrapper
  between a caller and its drain. The wrapper at `0x1539990` agrees
  only after reveal. The other four are `0x1569cd0`, `0x158b8e0`,
  `0x15ac910` and `0x15bb960`. The proposal leaves this assignment open.
* A separate rand draw link and the name link share 13 relocation
  symbols, kinds and addends. An intact 269-byte draw at `0x5a70e20`
  and a separate getter at `0x5bb9730` agree on a 16-byte zero-fill
  TLS object at signed offset −1,192. Its flag uses addend 8. The two
  address loads use addend 0. The PT_TLS file and memory sizes are
  2,848 and 4,480 bytes. Both references share the initializer and panic
  location. The aligned reseed counter is in .bss. This supplies
  independent evidence for the same static offset in the original
  generator record. It does not depend on the contents of either object.
* The UTC edge at `0x16297b2` selects slot `0x64e0990`. Of two matching
  Display bodies, only `0x156d7f0` through `0x64e0998` also appears with
  UTC in three outside functions. The slot sequence agrees with the draw
  references. An independent replacement helper at `0x15444d0` loads the
  four space and underscore masks at corresponding relative offsets.
  This resolves 37 aligned byte occurrences of the first mask.

## Independent limits

[references.log](references.log) keeps the output of the existing direct
reference checker on five whole compiler groups, four distinct windows.
The checker does not support TPOFF32. The generator is checked by the
separate prediction above and `byte_progress.compare`, including its
TPOFF32 instruction checks. The best single group for each of the other
four windows has 47 of 51 fields in equal direct classes. Both Command and
format_err pass their direct classes. The classifier may accept a
matching family member even where the destination cannot be predicted.
Conversely a predicted target address can be correct while the harness
builds a different specialization.

* Paths with six units keeps +366 at 253 bytes, a different source
  location at +423 and a differing callee inside the +623 destructor.
  Five units keeps the +285 collector at 891 bytes and the +423 location.
* The owned diagnostic retains the 306-byte capture specialization at
  +26 and a distinct callee inside the matching-size +66 constructor.

These direct discrepancies remain in [records.json](records.json).
There is no whole-link equivalence, runtime claim or milestone change.

## Unwind and data ownership

All 40 bytes of index rows, 344 FDE bytes and 156 aligned exception
bytes compare exactly, including 21 call-site rows. The object FDEs
for name, Command and paths lose four trailing zero bytes each at link.
The paths gap has 20 spare bytes. Six aligned LSDA starts from
`0x17a3e8` through `0x17a3fc` fit. The declared left edge compares
exactly. Its uniqueness does not follow from the external bounds.
[controls.json](controls.json) records all six post-reveal checks.

[scan.py](scan.py) reads both inline registries and every named shard.
[registry.log](registry.log) checks two local upstream revisions.
[policy.log](policy.log) checks the working tree and simulated changes.
Eleven covered intervals retain their existing owners. Only the name
generator has disjoint metadata. [generator-unwind.bin](generator-unwind.bin)
contains the predicted 8-byte search row at `0xba2194`, the 68-byte
FDE at `0x104af3c` and the logical 37-byte exception table at `0x175b88`.
The last action is filter −1 with an empty ULEB list after the type
base. Three alignment bytes are compared and excluded from the 113-byte
data proposal.

## Reproduce

From the repository root with Python 3.11+, pyelftools, capstone and
the existing static reference checker dependencies installed, run

```sh
p=research/work-items/RE-009-i3910-numeric37
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
python3 -B "$p/proposal.py" code
python3 -B "$p/proposal.py" data
```

For the original overlap comparison, use the two local commits if present.
The script disables lazy Git fetching.

```sh
python3 -B "$p/scan.py" b40f89d7835dfdc6a5b7d1d01c329839c3b91274 14dacee83ea41fff3211b3ba1358e1788b89c872
```

For fresh compiler sections use `bash "$p/replay.sh" --rebuild` on
Linux x86-64 with rustc 1.95.0 and offline Cargo caches for both locked
graphs. The build uses one job. [build.sh](build.sh) uses the existing
restore-directory dependency graph. [name-build.sh](name-build.sh)
uses the registration-retry graph with the repository's vendored rand
0.8.5 because that archive was missing in the offline registry cache.
The script checks that the resulting lock differs only by the rand
source and checksum and passes only the selected graph's rlibs to rustc.
The Linux builds and tests ran in private scratch. Paths in build logs
are shortened. The archived compiler objects were read separately to
check the extracted JSON, predictions and full direct groups.

[offline.log](offline.log) includes the static replay. Corruption checks
cover all hidden interval endpoints, 13 draw and 6 getter references,
19,360 image bit flips including the zero placeholder, 540 metadata
byte flips, 152 resolved field shifts, 6 TLS slot or opcode changes
and 67 direct referents. The open field is also tested under its mask.
The policy replay rejects 52 ownership, boundary and provenance changes.

## Replay on the expanded compiler table

The compiler comparison initially used `storage-reference-check/verify.py`
at SHA-256 `07631f8a7bb1cd29b9d44b936acb82b496d975b0fc9a9958c3f8c6461f938a97`. Its input check stopped when
`5f17350395` included a second table. Both functions used here, `check`
and `summary`, have identical source in the expanded version. The replay
now checks that version at SHA-256 `46e549f232da51e77101bf3f6131d2d980101bd3c7390b15544ee7af725107d4`.
It still reads the original compiler records and runs the negative controls.
