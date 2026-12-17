# RE-001 / #11390 / #3929: native layout of the 0x350e7e0 BTree cluster

Component: foundation / rust-alloc generic code. Worker 8. Sole target:
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Research base: `9228a69fadf2d3badc918016d2f1c26ffce01662`.
Only this new packet is changed. No registry or acceptance gate is requested.

The bounded question was which key/value and native node layout explains the
5,125-byte insertion cluster, and whether independent Rust instantiations
reproduce its complete native bodies. **The node layout is constrained; the
compiler comparison is negative.** Fourteen complete candidate bodies all have
unequal extents. No source-body equality or new reconstructed byte is claimed.

## Observations

The current ELF's actual FDE records describe `0x350e7e0..0x350fbe5` and
`0x351a320..0x351b725`: 5,125 bytes and 950 decoded instructions each. Every
internal direct branch lands on a decoded instruction boundary. Each has one
normal `ret`, plus panic/unwind paths. FDEs are not a complete function census;
these checks validate just the two specified extents.

The inferred Rust field names below label directly observed offsets, widths,
strides and allocation sizes. Addresses are ELF virtual addresses, not file
positions or rebased Ghidra addresses.

| Native region | Offset | Size/stride | Count |
| --- | ---: | ---: | ---: |
| value array | 0 | 80 | 11 |
| parent pointer | 880 (`0x370`) | 8 | 1 |
| key array | 888 (`0x378`) | 20 | 11 |
| parent edge index | 1108 (`0x454`) | 2 | 1 |
| initialized length | 1110 (`0x456`) | 2 | 1 |
| leaf allocation | 0 | 1112 (`0x458`) | 1 |
| internal child edges | 1112 (`0x458`) | 8 | 12 |
| internal allocation | 0 | 1208 (`0x4b8`) | 1 |

Allocation-error paths pass alignment 8. Key alignment remains ambiguous:
1-byte and 4-byte-aligned 20-byte keys give identical candidate extents. This
is a native node layout, not recovery of the original nominal Rust types,
serialization, or all validity/niche constraints of the 80-byte value.

The entry reads a three-qword handle through RSI (`+0`, `+8`, `+16`), copies
20 bytes through RDX and 80 bytes through RCX, and saves R8 as caller context.
RDI supplies the three-qword result destination. The nonfull branch increments
the two-byte length; the full branch chooses split pivots around 4/5/6, allocates
a sibling, moves array tails and repairs child parent/index metadata. The
`0x8000000000000000` marker participates in intermediate result handling.
Its existence alone does not identify the application's enum or owning type.

Examples in the first body: `0x350e801` loads length; `0x350e851..0x350e859`
computes `key_base + 20*index`; `0x350e96a` and `0x350e983` implement the
80-byte value stride/copy length; `0x350ea56` allocates a leaf;
`0x350f220` allocates an internal node; `0x350f654`/`0x350f65f` repair parent
and index; `0x350fa49`/`0x350fa95` pass alignment 8. Full relocation fields,
call sites, branch destinations and layout-displacement witnesses are retained
in [measurements.json](measurements.json); [raw-layout.txt](raw-layout.txt)
keeps compact instruction/byte excerpts from both complete decodes.

The only direct E8 callers found in `.text`, checked against their containing
FDEs and instruction boundaries, are:

- `0x370dd1e`, inside `0x370dcc0..0x370de93`, calls `0x350e7e0`.
- `0x370b7ee`, inside `0x370b790..0x370b963`, calls `0x351a320`.

This search does not cover indirect callers or data-held pointers.

## Sibling comparison and remaining cleanup distinction

The two target bodies have 4,984/5,125 raw-equal positions. They agree fully
only after zeroing 57 decoded address fields (228 bytes): RIP-relative
displacements and external direct control-transfer operands. Internal branch
operands, stack slots and layout constants remain unmasked. This is a
**target-to-target** classification, not a source reconstruction comparison.
The masked fields include unresolved data/helper bindings and earn no credit.

Cleanup calls select different direct callees: `0x34ae5d0..0x34ae6ae` (222
bytes) and `0x34ac670..0x34ac72b` (187 bytes). The packet preserves both actual
FDEs, full instruction listings and raw bytes. Both first inspect the word at
value offset 0 and then the word at `+0x18`, with a sign-overflow sentinel test
on the latter. They are **not identical destructors**. Thus identical insertion
layout/code shape does not establish identical application values. Their own
transitive helpers, allocation contracts and nominal identities remain open.

## Independently authored object experiment

[probe.rs](probe.rs) instantiates each of seven 80-byte value representations
with `[u8;20]` and `[u32;5]` keys. Size/alignment assertions run at compile time.
The entry points retained are `BTreeMap::insert`, `VacantEntry::insert`, and
`VacantEntry::insert_entry`. Two codegen units expose the full
`insert_recursing` definitions for comparison. Candidate destructors and the
adaptive enum are experimental layout controls, not proposed recovered code.

| Value candidate | Full emitted helper extent, both key variants |
| --- | ---: |
| plain `[u64;10]` | 3935 |
| opaque dropping `[u64;10]` | 4782 |
| one Vec plus seven u64 words | 4829 |
| Vec plus Vec/BTreeMap enum plus three u64 words | 4944 |
| two Vecs plus four u64 words | 5113 |
| opaque dropping ManuallyDrop of one-Vec representation | 5231 |
| opaque dropping one-Vec representation | 5259 |

All 28 candidate/target comparisons are `extent-mismatch`. No candidate is
truncated, padded, aligned by instruction edits or placed with target bytes.
The full native compiler object is retained under `native-objects/`; original
per-section bytes and actual ELF relocations are exported in the archive and
JSON. Every emitted helper starts at section offset zero and occupies its full
section. The nearest-size 5,113-byte result is a failure, not an almost-match.

The final source was built twice into separate output directories. Native
object hashes, extracted bytes, relocation lists and measurements repeated.
Licensed Rust sysroot code retains the accompanying copyright and MIT license;
new probe and replay code are MIT. Allocator dependencies retain their own
MIT/Apache licensing in the repository's existing vendored sources.

## Replay and checks

From the repository root, the default replay needs Python 3, Capstone and
pyelftools, the authenticated target, and the committed native object. It
redecodes the FDEs, checks the full native object, recomputes all comparisons
and checks the committed measurements. It executes no compiled program.

```sh
p=research/work-items/RE-001-i11390-r6w08-btree-insert80
python3 -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

An optional fresh compiler replay requires the three cached allocator rlibs
whose **exact digests** appear in `measurements.json.dependencies`, originally
provided under `work/regdeps/release/deps`. These build inputs are not bundled
in the packet; no claim of rebuilding jemalloc from scratch is made.

```sh
python3 -B "$p/replay.py" --rebuild --out work/w8-insert80-second
# For an equivalent cache location, also supply --deps <repository-relative-dir>.
```

Exact rustc flags: edition 2021, opt-level 3, overflow-checks=yes, lto=thin,
codegen-units=2, save-temps, relocation-model=pic, `-L dependency=<deps>`, and
`--extern tikv_jemallocator=<recorded rlib>`. `CARGO_BUILD_JOBS=2` is set.
Rust 1.95.0 / LLVM 22.1.2; Python 3.12.3; Capstone 5.0.7; pyelftools 0.33;
GNU binutils 2.42. [checks.json](checks.json) records commands and outcomes.
[checks.log](checks.log) retains concise offline outputs.

Controls reject a changed target opcode, shifted entry, and changed native
length displacement even with the sibling mask. A separately corrupted
compiler ELF object is rejected by the default replay. The target SHA-256
and actual FDE ranges are mandatory. Compiler relocation masks are not used
to claim equivalence for unequal extents.

`make doctor` and `make verify` passed before research; final packet validation
is recorded in the checks. Full suite/catalogue checks belong to the coordinator
as assigned. No inventory/literal inputs were interpreted or changed; no
`make reproduce` claim is made. No captured node, visor, generated executable,
network service, key operation or chain operation was run.

## Limits and next blocking question

This packet resolves the key/value strides and complete leaf/internal layout
for this cluster and rules out the retained simple native candidates under
the measured compilation profile. It does not resolve the original 80-byte
value validity constraints, helper closure, panic/data placement, LSDA/CFI
identity, original crate/CGU organization or whole-ELF equivalence. The exact
insertion reconstruction remains open. Next: explain the two different cleanup
callees and constrain the value's nested enum/drop layout from their callers
before expanding the type grid. RE-001's original full-scope gate stays open.
