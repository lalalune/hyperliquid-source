# RE-001 · Which paths reach the directory age calculation?

Foundation #3906, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Comparison baseline `540456efba8cb704a9b9614bd9c6be8e1917f581`. The
new code window is the complete 1,592-byte Rust alloc specialization at
ELF VA `0x153fe90..0x15404c8`, file offset `0x153ee90`. The additional
data window is the entire four-byte `find` object at VA and file offset
`0x459f44`. The seven supporting code windows already have registrations.

## Result

The command wrapper at `0x1501f40` hands an LF splitter to a set
constructor at `0x15b57a0`. Its call at `0x15b57e2` enters the collector.
The calls at `0x153fee6` and `0x1540313` use the same regular-file
predicate at `0x150bd10`. The first selects an entry before the initial
allocation of four 24-byte strings. The second applies the same filter
during iteration. The predicate calls metadata and compares the masked
file type with `0x8000`. It forces the cached argument summary on lookup
failure and discards the error. It follows a symlink to a regular file
and keeps the supplied spelling. A directory entry does not compete with
its children in the age reduction. No qualifying file or a failed
listing leaves the directory branch to use its own timestamp.

After collection, the set constructor selects insertion sort through 20
entries, otherwise the stable sort helper. The sorted bulk builder at
`0x1539de0` receives the strings. Duplicated lines collapse in the set.
Each split uses LF only. A CR inside the decoded buffer belongs to the
path. The earlier [output result analysis](../RE-012-node115-startup-output-1536720/)
covers trimming the entire stdout buffer before splitting.

| ELF VA | Scope | Raw equal | Equal outside RELA | Fields | Linked exact |
| --- | --- | ---: | ---: | ---: | ---: |
| `0x153fe90` | Vec of selected paths | 1500/1592 | 1500/1500 | 23 | 1592 |
| `0x1501f40` | Directory listing | 398/432 | 396/396 | 9 | 432 |
| `0x15b57a0` | BTreeSet of paths | 248/274 | 246/246 | 7 | 274 |
| `0x150bd10` | Regular-file predicate | 146/186 | 142/142 | 11 | 186 |
| `0x1531b10` | CharSearcher next match | 738/754 | 738/738 | 4 | 754 |
| `0x1539340` | Collector Vec drop | 116/124 | 116/116 | 2 | 124 |
| `0x15bf2c0` | Set builder Vec drop | 116/124 | 116/116 | 2 | 124 |
| `0x150c590` | Metadata I/O error drop | 189/209 | 189/189 | 5 | 209 |

The new linked collector SHA-256 is
`f586055ee5079e30d85af2d4948d4156798e7165a09aa0e6146a5c021ad29359`.
All 3,695 compared bytes agree after placement, with zero masks. All
eight functions have complete matching STT_FUNC sizes and FDEs, including
their CIE bytes. The five functions with exception tables match the
entire LSDA. The collector uses CIE `0x103d604`, FDE `0x104f654`
and LSDA `0x179254`, with lengths 32, 84 and 56 bytes.

## Evidence and controls

The [file utilities](../RE-009-node115-file-utils/) probe without the
regular-file filter also matched the wrapper outside relocation fields.
That wrapper alone cannot establish the item type or filtering. The
[set constructor](../RE-012-node115-startup-end-height-helpers/) previously
identified the collector address. The [listing work](../RE-001-node115-foundation-listing/)
found its regular-file predicate. This build follows full compiler symbol
names across the wrapper, set and vector objects, including both references
to one predicate. On metadata failure, normal and unwind cleanup call
the same 209-byte I/O error destructor. The two Vec cleanup functions have
`Vec<String>` call sites. Identical bodies could serve other types too.

[verify.py](verify.py) reads the Rust objects and plans placements before
accessing any of the eight target instruction ranges. It checks the
[helper inventory](dependencies.json), sibling calls, dynamic symbols,
PLT and GOT records, the argument cache and Once table, and the full
compiler Location records including their paths. The base copy of
`pattern.rs` at line 461 column 55 is the only such record in
`0x63f0000..0x6400000`. The collector and character search reference
the same compiler symbol. The wrapper's PC32 reference at offset `0x2e`
points to a four-byte SHF_MERGE object. The registered slash and null
objects bracket its position. The bytes `find` also occur elsewhere in
the ELF. No global uniqueness assumption is needed.

Only actual four-byte PC32, PLT32 and GOTPCREL fields receive values.
The placed field is S + A − P. Two argument-cache references use a
positive addend of 20 to access the state at offset 24. The remaining
addends are −4. [comparison.json](comparison.json) records raw differences,
placed destinations, complete frame records, original VAs, file offsets,
body hashes and offsets into [linked.hex](linked.hex). All 63 single-field
redirects by eight bytes pass a relocation-only comparison and fail the
exact comparison. Reversing placement restores the input instructions. The Python tests also change the LF delimiter, predicate callback
identity, file mode, first allocation, word, Location, vtable, drop
instructions, unwind program and exception actions.

## Reproduction

Use a Linux x86-64 checkout with the authenticated artifact and the
locked Cargo inputs available offline. The [validation log](validation.txt)
records hashes and tool versions. The two builds on Boat used separate
dependency targets prepared from the two pinned manifests in
[build.sh](build.sh). Missing public Cargo archives were taken from the
local cache after SHA-256 comparison with the lockfiles. Run from the
repository root with new scratch directories.

```sh
p=research/work-items/RE-001-foundation-directory-collector
mkdir -p work/collector
for build in a b; do
    out="$PWD/work/collector/$build"
    CARGO_TARGET_DIR="$out/target" nice -n 19 bash "$p/build.sh" "$out"
    python3 -B "$p/verify.py" "$out"
done
python3 -B "$p/verify.py"
python3 -B -m unittest discover -s tests -p 'test_foundation_directory_collector_115.py' -v
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The four archived ET_REL objects are [find](find.hex), [set](set.hex),
[collector](collector.hex) and [cache](cache.hex). A single build emits all
eight measured bodies. The cache object supplies promoted data records.
Rust 1.95.0 ThinLTO and checked arithmetic produce the compared sections.
The root
[fixture](roots.rs) consumes supplied output without starting a command.
Only the independently compiled test executable runs. Its six tests
create files and links in the fresh synthetic directory. They exercise
errors, LF versus CR, duplicate paths, missing files, directories,
symlinks, sizes through 513 files and directory-age fallback, and compare
collection with the existing Rust `listing::regular_files` implementation.
No node, shell command from a fixture, or captured runtime state is used.

## Error-drop control and limits

Retaining a sibling `std::io::Error` to boxed error conversion in
[fu.rs](fu.rs) keeps a pointer-taking destructor for the type. The Rust
probe takes a function pointer and never invokes the conversion. This
change reproduces the 186-byte metadata predicate in the same object as
the 432-byte wrapper. The compiler makes the destructor addressable for
the trait object. The original program's reason for retaining that ABI
is unknown.

Without the conversion, the [earlier find object](control/find.hex)
has the same wrapper bytes but a 188-byte predicate. In that variant only,
a separate one-unit [listing probe](control/predicate.rs) reproduces the
186-byte body. The replay checks both earlier compiler outputs against
the selected build and preserves the [control log](control/validation.txt).
To rebuild that experiment with an isolated dependency tree, run
`CARGO_TARGET_DIR="$PWD/work/collector/control/target" nice -n 19 bash "$p/control/build.sh" "$PWD/work/collector/control"`.
The [rebuild](control/rebuild.txt) reproduced both control object hashes.
The control is excluded from the coverage totals.

The full-chain build's own `Quoter::join` and bulk builder copies measured
428 and 213 bytes against 469 and 207 respectively. Their target bindings
rely on independent [quoting](../RE-012-node115-startup-join-15b0450/)
and [bulk construction](../RE-001-node115-foundation-listing/) results.
These are function placements from reduced Rust builds. The original
build partitioning, process creation, nested dynamic dispatch and the full
ELF remain open. No component gate is requested. Can one placement also
retain the 469-byte quoting specialization and the full sorted builder?
