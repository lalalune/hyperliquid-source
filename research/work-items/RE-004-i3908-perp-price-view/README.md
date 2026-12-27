# RE-004 #3908 · Perp price view and input iterators

The Linux x86-64 node #115 function at 0x366d200 consumes two input maps,
requests a mark map and returns three lists plus diagnostics. A Rust rebuild
reproduces the full caller and two iterator specializations after accounting
for the ELF relocation fields. These are the three open caller leads in
RE-004-node115-assets-identity-inventory. The surrounding action, validation,
mark pricing and output consumer have their own boundaries.

Target SHA-256 is
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The source reference is 9a2a6afe921c4a56ff61f620fda1fd5f4cac156f
with the accompanying RE-004 PerpAsset::wire_id implementation. Input hashes
are in inputs.sha256. Names and crate boundaries are inferred.

## Reproduce

Run at the repository root on x86_64-unknown-linux-gnu with rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.

    p=research/work-items/RE-004-i3908-perp-price-view
    sha256sum -c "$p/inputs.sha256"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh"
    python3 -B -m unittest discover -s tests -p 'test_assets_perp_price_view_115.py' -v

build.sh uses direct rustc builds, the pinned sysroot, repository source
and the allocator declarations from RE-001-node115-oracle-row-cleanup.
No Cargo package resolution is involved. It creates a temporary build
under work and deletes that directory on exit. Only the independently
authored Rust tests run. The node and the linked probes are parsed
statically. The unresolved marks boundary and allocator symbols are
permitted only to produce ThinLTO objects for inspection.

The initial capture used build.sh --write to save bodies.bin and census.json.
A second clean invocation compared both complete files for equality.
offline.log records both builds and tests.log records four additional
static checks and the isolated three-row byte_progress.load_coverage result.
The six caller cases and eight reused Rust tests passed in both profiles
on both runs. Fixtures cover decimal ties, negative and zero inputs, messages
in conversion and lookup order, suppressed misses, wrapped VecDeque storage,
64 and 65 entries, DEX and position errors, the displayed sentinel, and
overflow on multiplication and addition. The mark fixture records the
two validated maps and checks the forwarded timestamp, tag and book data.
It supplies explicit mark rows independently of the price algorithm.

## Evidence and attribution

All addresses are ELF virtual addresses. The disassembly spans the complete
.text FDEs, excluding their following 4, 3 and 3 INT3 bytes. Each rebuilt
extent is the complete STT_FUNC in a saved ThinLTO relocatable object.
census.json contains the FDE, CIE and LSDA references, target bytes,
per-field symbol and destination, source offsets, raw comparison and
the unequal candidate in each row. bodies.bin concatenates only independently
compiled symbols in the table order.

| #115 VA range, end exclusive | Owner | Instructions | Raw equal | Fixed equal | ELF fields |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x366d200–0x366df0c | Assets | 679 | 3189/3340 | 3172/3172 | 42 |
| 0x3dbda80–0x3dbdf6d | Rust alloc | 287 | 1186/1261 | 1185/1185 | 19 |
| 0x3dcc920–0x3dcce0d | Rust alloc | 288 | 1187/1261 | 1185/1185 | 19 |

An E8/E9 and FF15/FF25 scan of .text, checked against instruction boundaries
in each enclosing FDE, resolves three indirect calls via the RELATIVE slot
0x64e7ca8. Sites 0x2c50fa8, 0x55bf508 and 0x55c0608 lie at offset 0x5f8
of the respective 4344-byte callers at 0x2c509b0, 0x55bef10 and 0x55c0010.
Each caller passes the output at outer +8 and stores tag 0x1a2 after return.
This scan does not enumerate all possible register-indirect dispatch.

The return pointer is in RDI. The model uses a 12-byte timestamp in RSI
and a 21-byte tag in RDX, both by reference. RCX and R8 address consumed
32-byte maps with 24-byte key and decimal rows. R9B holds the source.
The two stack arguments carry context and books. A 512-byte book stride
in the caller constrains the opaque book argument. These are partial views
of the containing types. The helper at 0x4479c90 has its own interpretation
of that context and need not read all caller arguments.

The caller invokes 0x3dbda80 and 0x3dcc920 at 0x366d31c and 0x366d3c0,
each followed by 0x3cc57c0, the existing word-map collector. All three
validation calls in the first iterator set R8D to zero, all three in the
second set it to two. Both call 0x366c160. Each nonzero return yields a
16-byte key and price pair. Rust identifies both functions as alloc Vec
SpecFromIter monomorphizations for filtered owned map iterators. They count
only toward the rust-alloc dependency. The externally observable domain
logic, contextual key construction and list assembly are in the caller.
The Assets attribution follows that role and its three caller leads.
The overflow location in l1/src/asset/pdi.rs alone cannot identify the
original containing module. The same price path crosses action and risk code.

At 0x366d40f the caller requests marks from 0x4479c90 using the two validated
maps. It reads the market count at context +0x10. Empty input ranges skip
key multiplication. Each populated position uses checked dex × 10000 + i,
with dex at +0x50. Lookup order is Spot, ExternalPerp, Mark. A miss generates
a message only for Spot or Mark and only outside the set at +0x4c8.
A suppressed hit still appends a row. The result has 24-byte vectors
at +0x00, +0x18 and +0x30 in Spot, Mark, ExternalPerp order. Source is at
+0x48 and the warning vector at +0x50. The diagnostic template at 0x43af28
matches all 60 bytes of the compiler object. Its display references resolve
to 0x35c2d20, 0x46f3b70 and 0x3d66320. The displayed key uses the shared
PerpAsset::wire_id mapping. The invalid sentinel is 4294967295.

## Comparison and limits

The two spellings in view.rs implement the same lookup and error policy.
Both use opt-level 3, checked overflow, ThinLTO and 10 codegen units.
The grouped build uses the sink pass and likely-branch-weight 3. It matches
the caller but produces 1073 bytes for each iterator. The explicit loop
and inline hint on the missing-price formatter match both iterators and
produce a 3358-byte caller. The three unequal bodies and relocation tables
remain in census.json. No single-profile match is claimed.

compare.py checks each 4-byte PC32, PLT32 or GOTPCREL operand with addend
−4 against its own instruction and pinned destination. It follows the
RELATIVE slots and the _Unwind_Resume PLT entry. The 80 fields account
for 320 bytes. All 5542 fixed bytes match. The raw score is 5562/5862.
The three normalized frames agree on range, CFA, CIE, personality, LSDA
and types using tools/unwind_compare_115.py. Each has 68 CFA bytes.
LSDA lengths are 89, 73 and 73. The checker tests swapped iterators,
truncation, extension, one-byte shifts, corruption of every instruction
opcode, omission of each field, changed symbols, kinds, addends, field
offsets and corrupted destination displacements. No compiled code is patched.

The source-side validation, ring search and mark call have small forwarding
functions. Their outgoing symbols are recorded. Separate helper bodies,
allocator linkage, dynamic library resolution and whole-ELF equivalence
remain outside this comparison. The Rust validation boundary uses the
shared decimal scaler. Exact panic payloads and malformed raw decimal
encodings are outside its test contract. The target overflow location
0x6468e50 names l1/src/asset/pdi.rs line 32 column 14, while the compiler
emits probe.rs line 145 column 21. The location data therefore differs.
The next question is whether an independently compiled 0x4479c90 producer
can be joined to this caller with matching linkage and the same arguments.
No component gate or complete node equivalence is requested.
