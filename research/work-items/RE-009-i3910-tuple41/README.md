# RE-009 #3910 · Error methods reached through Storage dependencies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `a75b51a99d25661bbe74bc854e1bbaf11841283f`. Static analysis only.
All addresses below are ELF virtual addresses. The new probe and comparisons
are MIT. The vendored sources and Rust sysroot retain their own licenses.

All 14 proposed bodies match, **223/223 bytes with zero masks**, up from
169 raw bytes. All 167 bytes outside the fourteen four-byte relocations
already agreed. Two zero displacement bytes matched by coincidence.
The same prediction also places 416 bytes of unwind material. The entries
remain Foundation dependencies. No change to first-party Storage coverage,
a progress gate, or a claim of whole-program equivalence follows.

## Evidence and replay

- [Full Linux rebuild](complete.log) used one low-priority CPU on an
  existing Boat worker. No captured executable, generated archive or
  chain service ran. [Local static replay](offline.log) and the Linux
  run agree on the bytes, metadata, reference classes and 789 rejections.
- [comparison.json](comparison.json) records the raw differences, original
  compiler names, all fields, prior counts and new digests.
  [previous.json](previous.json) preserves the ten
  `foundation-alt-serde-json-seq-tuples-w2` and four
  `foundation-alt-indexmap-dupkey-wave1` records. Those collections identify
  where a shape was first found. Several original symbols also appear with
  unrelated types. The proposal keeps IDs, labels, owners and the full
  original records as `prior_candidate`. The inferred roles are separate.
- [prediction.log](prediction.log) and [prediction.json](prediction.json)
  are the first four-codegen-unit forecast. [eight.json](eight.json)
  records a subsequent eight-unit build that improves the boxed method
  comparison. Both produce [placed.bin](placed.bin) with SHA-256
  `b6fd23542dfa062a87173718d438edd39028e0e6d03e4b59aaf03b1b509991d3`.
  [records.json](records.json) has twelve data and two code references
  under the existing Storage reference checker. [initial.json](initial.json)
  preserves two earlier `other` results.
- [inputs.sha256](inputs.sha256) and [vendor.sha256](vendor.sha256) pin
  the old comparisons, checker modules, Rust adapter and crate sources.
  The original labels already included some observed TypeIds and table
  addresses. This is a retrospective prediction using independently
  sourced objects and disjoint observations. The solver takes no prior
  row, target displacement, preselected TypeId or table address as input.

From the repository root, use Python 3.12 with Capstone 5 and NumPy 2.
Each command requires a fresh destination. The first replays detached
compiler records. The second also builds eight static archives, requiring
Linux x86-64, GNU ar and the installed Rust 1.95.0 toolchain.

```sh
p=research/work-items/RE-009-i3910-tuple41
mkdir -p work
bash "$p/replay.sh" work/tuple41-static
bash "$p/rebuild.sh" work/tuple41-build
```

The scripts write scratch proposals in `export/` or `replay/export/`.
No registry files are changed. The full Linux run preceded addition of
this README and the run's own log to the manifest.

## Body and field comparisons

Offsets point to the four-byte displacement. The two display destinations
are GOT slots. Every other destination is the immediate data address.

| Start | Offset | Destination | Prior raw | Placed | Inferred role |
| --- | --- | --- | --- | --- | --- |
| 0x14c5a80 | +0x6 | 0x452650 | 10 | 14/14 | QuoteError TypeId |
| 0x14c5ad0 | +0x6 | 0x454280 | 10 | 14/14 | ErrorImpl of QuoteError |
| 0x294a910 | +0x10 | 0x64df720 | 16 | 20/20 | String Display |
| 0x4234520 | +0x3 | 0x7c95c9 | 9 | 13/13 | default Error description |
| 0x42345f0 | +0x6 | 0x455710 | 10 | 14/14 | ErrorImpl of MessageError over String |
| 0x4234650 | +0x6 | 0x451f00 | 10 | 14/14 | MessageError over String |
| 0x430b290 | +0xe | 0x7ca268 | 21 | 25/25 | fmt::Error Debug form |
| 0x4775340 | +0x6 | 0x451f00 | 10 | 14/14 | MessageError over String |
| 0x4e184c0 | +0xe | 0x918544 | 22 | 25/25 | fmt::Error Debug |
| 0x4e62520 | +0x6 | 0x451f00 | 10 | 14/14 | MessageError over String |
| 0x4ecdef0 | +0x6 | 0x649e120 | 7 | 11/11 | object_boxed for fmt::Error |
| 0x4ecdf00 | +0x6 | 0x649e198 | 7 | 11/11 | object_boxed for TryFromIntError |
| 0x57b9360 | +0xe | 0x935e5b | 21 | 25/25 | fmt::Error Debug |
| 0x5c3ed30 | +0x5 | 0x64df4b0 | 6 | 9/9 | borrowed io::Error Display |

### Compiler inputs and isolation

[driver.rs](driver.rs) keeps four anyhow constructors and the three
formatting functions alive through typed function pointers.
[compile.sh](compile.sh) uses Rust 1.95.0 `59807616e`, LLVM 22.1.2,
opt-level 3, overflow checking, ThinLTO and the
[thin39 allocator ABI](../RE-009-i3910-thin39/adapter.rs). This is an
isolated compiler experiment. The ABI declaration permits comparison
without a linked allocator. It supplies no executable allocator semantics.

[verify41.py](verify41.py) recalculates the shlex 1.3.0 and anyhow 1.0.86
metadata values `01a9a8c4f355cbad` and `4476ca55770fb53a` using only the
[unit description](../RE-002-node115-cargo-metadata-oracle/node-units.tsv),
[anyhow build-script records](../RE-002-i11387-typeid-version-rows/units.tsv)
and existing Cargo metadata calculation. [capture41.py](capture41.py)
and [extra41.py](extra41.py) read the actual ELF objects in the archives.
Their [initial](compiler.json) and [additional](extra.json) records
contain object hashes, symbols, RELA metadata, unplaced bodies, literals,
method slots and CFI. Archive hashes are in [full.log](full.log) and
[family.log](family.log). [rebuild.log](rebuild.log) checks the second
compilation in a different directory.

[model41.py](model41.py) accepts registered starts and sizes. It excludes
those 14 bodies from the peer index and denies overlapping reads.
The ELF reader supplies section and unwind indexes. The prediction view
discards the 14 target FDE descriptors and scrubs all bodies, their
header slots, their FDE bytes and the shared CIE before solving. Only
RELATIVE records populate its pointer and GOT maps. Three fills
`00`, `90` and `cc` give identical results. [solve41.py](solve41.py)
checks the compiler's RIP instruction and zero field before applying
`S + A - P` with addend −4. The prior records, original operands and
post-comparison audit enter verification only after the forecasts.

The common CIE address follows from 3,656 disjoint 20-byte FDEs of the
relevant code sizes. The preceding and following records for that CIE
leave gaps of the compiler's record lengths, including a two-entry
gap at the boxed pair. Sorted code starts give the header slots.
The compiler emits no LSDA or personality here. Fourteen 20-byte FDEs,
fourteen 8-byte header pairs and one 24-byte CIE match byte for byte.

### Error dispatch

[dispatch41.py](dispatch41.py) finds 46 six-method ErrorVTable candidates
using the compiled borrow, box and downcast shapes. Twelve dispatches
have downcast IDs from the four compiled groups. Borrow and box return
different trait tables. Offset +56 holds their type methods. The code
checks each table's raw layout, RELATIVE slot set and Display supertrait
linkage. Sixteen-byte compiler identities each have one literal occurrence.
The shlex dispatch at 0x63fa258 distinguishes the borrowed and boxed
methods. The String downcast at 0x454c30 differs from the wrapped
MessageError TypeId at 0x451f00 and its outer ErrorImpl at 0x455710.
The default description uses a 40-byte compiler literal. Both flanking
13-byte functions name the same copy.

The two missing box methods have indistinguishable unplaced code. The
outer type methods leave two fmt::Error choices and three TryFromIntError
choices. Five disjoint boxes sharing the backtrace callback agree at
offsets 24, 32, 48, 64, 72 and 80. Requiring this tuple and the correct
TypeId leaves one choice per type. Swapping their equal-layout tables
passes a shape-only test and fails the typed check.
[tables.json](tables.json) compares all eight immediate code slots and
the Display table relationship. With eight units the destructor at
0x4e51c40 is 16 bytes and its branch reaches the 316-byte LazyLock drop
form at 0x582ae20. Six copies have that latter shape. The Debug method
at 0x4ece870 reaches the unique 1,073-byte anyhow debug form at 0x14566a0
through 0x64dfc18. These child comparisons omit their recorded relocation
fields. The recursive destinations of those fields remain open.

### Display and Debug

[format41.py](format41.py) follows the
[directory collector](../RE-009-i3910-dep-twin-callee/) at 0x23702c0+0x63
and both [decoder](../RE-001-node115-storage-value-decode/error-dispatch/)
arguments at 0x5c3ee30+0x2a and +0x12c. It checks the slash template and
the distinct marker and data I/O messages. The linked referents of the
compiler symbols each have one code candidate and one GOT slot.
Formatter::pad at 0x167fa70 matches 1,065 bytes outside four fields.
The io::Error formatter at 0x5ca84b0 matches 631 bytes outside 23 fields.
All 62 disjoint 20-byte wrappers select the same pad slot. The 100
nine-byte wrappers use 49 distinct slots, so shape alone is insufficient.

Five panic sites lead through zero-sized Debug tables to three methods.
They include the [core hub](../RE-009-i3910-core-hub-tables/) and
alloc String formatting failures at 2916:14. The ruint serializer case
is an unwrap at 48:10. Its original Rust type remains an inference.
The 0x4e184c0 method is also the Debug slot of the independent fmt::Error
trait table at 0x649dfb8.

There are 340 occurrences of `Error` in .rodata. Of 57 disjoint methods
with this compiler shape, 49 name exactly that text. Their literal
addresses strictly increase in code order. Assuming that this order
extends across the held methods leaves intervals containing 10, 3 and
6 occurrences. The second assumption is that a standalone literal
does not share a suffix of a longer diagnostic. Independent pointer and
length pairs, including two indexed PrecompileError arrays, identify
9, 2 and 5 such suffixes respectively. None of the 49 peers uses any
excluded suffix. The surviving copies respectively precede Success,
occupy a five-byte gap between TryFromIntError and ParseIntError, and
are independently named at 0x57e9100+0x17. [eight.json](eight.json)
records every excluded occurrence and witness. Leave-one-out testing
of the 47 interior peers gives ten correct unique choices and 37
ambiguities. The rule fails closed on those ambiguities.

## Negative results and scope

The initial four-unit driver predicted the same raw bytes before opening
the windows. Its shared destructor is 59 bytes against 16, leaving two
`other` references. The six- and eight-unit drivers both keep every text
and unwind comparison and match the shorter destructor. Twelve and sixteen
units pad the io wrapper's CFA to eight bytes against four. The system
allocator control has a 623-byte I/O helper with no match. Flipping
one bit of each crate's metadata removes three shlex and five anyhow
identity observations, including repeated uses of the same ID. The
[controls](controls.json) also perturb every relocation, every byte of
placed text and unwind material, both GOT bindings, table choices,
panic methods and all sixteen discarded suffixes.

[audit41.py](audit41.py) runs the unchanged `refs.windows` only after
the prediction. [alternatives.json](alternatives.json) retains all 94
hits per tested profile, grouped with multiplicities. The post-comparison
tool's body field is discarded. Its class can accept several same-shape
answers, especially for pointer-bearing tables. The independent type
and method checks above determine the interpretation. No source spelling,
compiler partition of the full node, complete helper graph, dynamic
behavior, dependency reassignment or new registered data range is claimed.
