# RE-005 #3912 · Hip3 register-asset writers in node #115

Linux x86-64 ELF, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static checks against pin 3ec973d625a1aced38545d4d46000651ed099323.
Addresses are ELF virtual addresses, ends exclusive. No captured executable or probe was run.

## Which requests do these two FDEs buffer?

| Error type | Window | FDE | LSDA | Raw equal | Equal outside RELA | Independently placed |
| --- | --- | --- | --- | --- | --- | --- |
| serde_json | 0x46ada30..0x46ae059 | 0x12bb2c8 | 0x347370 | 1413/1577 | 1405/1405 | 1577/1577 |
| rmp_serde | 0x46ae060..0x46ae709 | 0x12bb314 | 0x3473f8 | 1540/1705 | 1533/1533 | 1705/1705 |

The pin's mapped action-wire inventory marked these as bracketed residuals.
The action-wire attribution follows the Hip3DeployAction serializers.
At 0x36a8611 the caller at 0x36a8550 calls 0x467b4a0, which calls the
JSON body at 0x467b4bd. The callers at 0x36a77e0 and 0x36a9460 call
0x467a2c0 at 0x36a78e0 and 0x36a9560. Its 0x467a2e2 call enters the
MessagePack body. The packet checks these five direct edges and records
the containing body digests. The two writers return serde Content.

Both allocate 400 bytes for five buffered fields. The name is
RegisterAssetRequest. In source order, coin comes from +0 and wraps
UnvalidatedCollection in UnvalidatedString, szDecimals reads the byte at
+0x35, oraclePx wraps DecimalString at +0x18 in Unvalidated, marginTableId
uses the field writer on +0x30, and onlyIsolated reads the boolean at
+0x34. Both calls to 0x45a2dd0 pass the inner name and string.
The extra oracle wrapper matters to the content layout. The plain
DecimalString field in src/node115-alt-trading-action-serialize/src/deploy.rs
does not express that layer. The struct in request.rs is the
inferred MIT probe. No change to the shared implementation is included.

## What the compiler and placement establish

build.sh uses the locked, vendored dependencies, wrappers and partition
probe of [the Request2 serializer](../RE-005-i3912-register-asset2-content/README.md).
prepare.py gives the compiler both field and variant uses. The second
request is a code generation control. In JSON its coin and oracle types
are distinct so the measured field writes can inline. The JSON profile
also outlines the transitive MarginTableId newtype serializer to preserve
the caller's error branch. The partition weights are 4/8/14 in JSON
and 5/10/14 in MessagePack. The types and roots outside request.rs
model compiler decisions, with no claim about other deploy variants.

Two separate Rust 1.95.0 ThinLTO compilations using a shared offline
dependency cache reproduce each complete ET_REL object digest. The code
units have three partitions, optimization level 3 and overflow checks.
The object files remain under the supplied build directories. records.json
preserves the object identities, measured STT_FUNC bytes, exact symbol
names, raw relocation fields, exception tables, frame records and role
bindings. unplaced.bin concatenates the original symbols in the order above.
Each symbol has nine R_X86_64_PC32, fourteen PLT32 and twenty GOTPCREL
fields with width four, zero object bytes and addend -4.

neighbors.py resolves S+A-P before it compares the two subjects. Most
roles use the independent matched sibling at 0x46afc60. The JSON
marginTableId call uses the sibling site 0x46b0af6 in 0x46b06a0.
The adjacent name sequence before RegisterAssetRequest2 fixes
RegisterAssetRequest at 0x7db525. The key sequence starting at szDecimals
fixes onlyIsolated at 0x7da40e. The two Content drop symbols have two loop
uses and six landing-pad uses. The corresponding sibling destinations
are 0x3d90d10 and 0x46ecd10. This assignment is an inference from the two
usage counts and the sibling. Its two copies are kept distinct.
A test refuses any read of either measured code range during placement.
placed.bin contains the resulting compiler bytes with no residual masks.

The 32-byte CIE and 76-byte FDEs match after placing the personality
pointer, CIE distance, function start and exception pointer. The
personality slot 0x64efa28 resolves to 0x5cad7b0. Both 136-byte
exception tables match in full. Tests corrupt each fixed byte, shift
each operand, exchange real helper or literal addresses and mutate
every CIE, FDE and LSDA byte. The target digest, all three direct
caller paths and the generated evidence are checked again in replay.

The two body comparisons leave callee equivalence open. In particular
grow_one compiles to 88 bytes versus 100 at 0x43bc0c0. Both margin
writers compile to 403 bytes versus 508 at 0x45a5850 and 536 at
0x45a8050. Stable role bindings do not prove those bodies or the
allocator. No whole-ELF, original-source, runtime or gate claim follows.
The two candidate files are alternatives for the same windows. Neither
is registered by this packet.

## Reproduce from the repository root

    d=research/work-items/RE-005-i3912-asset-neighbors
    export CARGO_TARGET_DIR="$PWD/work/ane-deps"
    bash "$d/build.sh" work/ane-probe-c
    bash "$d/build.sh" work/ane-probe-d
    python3 -B "$d/neighbors.py" work/ane-probe-c work/ane-probe-d --candidates
    python3 -B "$d/neighbors.py"
    python3 tools/run_tests.py --only tests/test_action_wire_asset_neighbors_115.py
    (cd "$d" && sha256sum -c MANIFEST.sha256)

The optional --candidates writes work/candidate-helper.json for the
original object plus relocation fields and work/asset-neighbors-placed.json
for the fully placed version. Tools used include pyelftools and GNU c++filt.

## Three other bracketed functions

The same pin's action-wire inventory also bracketed the three functions
below. Their callers support different component assignments. owners.py
scans the entire executable .text for E8/E9 rel32 and FF15/FF25 RIP-relative
references to their relative slots. Each hit must decode as a call at an
instruction boundary within the enclosing FDE. This leaves possible
unobserved uses through registers or computed tables.

### 0x44b7020..0x44b76d8 belongs with action-dispatch

The 1,110-byte routes at 0x2cf0c40, 0x532ef40 and 0x532f3a0 each
call through 0x64e7fa0 at +0x1bb. See the [ApproveAgent entry
comparison](../RE-010-node115-approve-agent-entry/README.md).
All three compare byte length with 100 at +0x100 and bypass the
parser on zero at +0x18d. Thus neither an absent name nor an explicit
empty name reaches this helper through these callers. In isolation the
helper branches at +0x17 to the 0x57 error store on empty input.
That distinction explains the empty-name handling in action-dispatch.

The Rust probe checks the trailing valid_forever marker after trimming
the end. The prefix must be empty or end with whitespace. The result is
a trimmed optional name and no deadline. A remaining occurrence fails
with 0x57. Otherwise splitn(3, "valid_until") distinguishes zero, one
and repeated delimiters. A plain name is retained with a 7,776,000-second
deadline interval. Two pieces lead to trimmed u64 parsing, the separate
[checked millisecond conversion](../RE-001-node115-p06-millis-error/README.md)
at 0x3d4f490, then trim-to-Option at 0x44b6f90. A repeated delimiter
or invalid integer reaches 0x57. The success discriminant is 0x1a2.
The modeled ActionError variants are layout witnesses, without a claim
about the complete error enum. from_millis is an unresolved ABI declaration.

| FDE | LSDA | Raw equal | Outside RELA | Independently placed |
| --- | --- | --- | --- | --- |
| 0x12a68d0 | 0x33bcf8 | 1592/1720 | 1588/1588 | 1720/1720 |

One codegen unit and returning the tuple from each match arm preserve the
instruction order. A probe with 16 units and separate assignment emitted
1718 bytes. The measured single-unit builds give identical ET_REL digests.
The 33 unlinked operands comprise four PC32, eight PLT32 and 21 GOTPCREL
records, width four and addend -4. name-unplaced.bin contains those zero
fields. After placing its references, name-placed.bin matches the entire
function. The 32-byte CIE and 84-byte FDE agree after the same four
address adjustments as above. All 48 exception-table bytes including
alignment padding agree, with three protected ranges.

Placement uses the separate split and trim-end calls at 0x44c845e and
0x44c8486, the contains call at 0x446a918, the trim call at 0x44b6fa1,
and the [already matched trim wrapper](../RE-010-i3912-agent-name-trim/README.md)
whose compiler body digest also agrees here. The unwind reference comes
from the RegisterAssetRequest2 sibling. Each required GOT target or import
has one slot. The two concatenated markers occur once in .rodata as do
the maximum-time and seconds constants. A test blocks reading the parser
while deriving these placements. Separate checks compare all 27 call and
six data references, each fixed byte, all operand bytes, caller conditions
and every CIE, FDE and LSDA byte. The contains and split collector bodies
remain different sizes, respectively 1528/2437 and 775/345 bytes in
compiler/target order. No callee credit is claimed.

### 0x50a8630 and 0x50a8b10 copy exchange fill participants

| FDE range | Stride | Call sites | Compiler bytes | Target bytes | Ordinary paths | Error paths |
| --- | --- | --- | --- | --- | --- | --- |
| 0x50a8630..0x50a8b07 | 288 | 14 | 1269 | 1239 | 110 | 44 |
| 0x50a8b10..0x50a900f | 296 | 26 | 1306 | 1279 | 220 | 88 |

Both are **extent mismatches**. No normalization, byte credit or window
candidate is supplied. The 288-byte route is reached twice at +0x50d and
+0x58d from each of 0x593a7a0 and 0x593b2f0. The 296-byte route is reached
twice at +0x669 and +0x6de from each of 0x593be40 and 0x593cad0.
The [tag-8 journal analysis](../RE-006-i3915-flush-update/README.md)
identifies these as perpetual and spot fill paths. Other direct users
include 0x5b02270 and 0x5b018a0. This points to exchange/orderbook
processing. Which crate originally owned each monomorphization is open.

The model reuses the [exchange participant layout](../RE-010-i3919-exchange-side-clone/README.md)
with explicit checked allocation for 32-byte rows. At +0x14 the old input
pointer is loaded through RSI, at +0x17 a stride is added and at +0x1e
the cursor is updated before any heap operation. The two optional buffers
are at stride minus 104 and stride minus 200. The inner layer tag 2 skips
its buffer. Tag 0 still visits that buffer. Tag 1 also copies a 28-byte
header. Each capacity calculation tests the high five bits of the row
count and compares the shifted value against 2^63 minus eight.

The second allocation error alone has an active cleanup landing pad.
The target protected intervals are [522,531) and [545,554) with pads
at offsets 1184 and 1224. Each doubles the saved outer capacity to
exclude zero and the absent sentinel. Otherwise it frees the fresh outer
pointer with size capacity times 32 and flags zero, then resumes the
exception. The compiler has different PCs and spill locations.

participants.py labels static definitions through all acyclic control
flow from +0x21, including spills, calls and shift/overflow checks.
It requires the same ordered branch predicates and directions, allocator
and copy operands, active output fields, error sizes and cleanup ownership.
All 330 ordinary and 132 error-path signatures agree. These counts include
syntactic paths with potentially incompatible guards. They are neither
execution counts nor a proof that every path is feasible. Each compiler
body has eight GOTPCREL and two PLT32 operands. Corruption controls target
the cursor increment, scale, callee addresses, addends and cleanup pad.
The inferred layout excludes padding and inactive option payloads.
Unwind equivalence on the clones is limited to the cleanup roles.

### Reproduce the alternate-owner checks

    d=research/work-items/RE-005-i3912-asset-neighbors
    bash "$d/owners-build.sh" work/ane-owners-c
    bash "$d/owners-build.sh" work/ane-owners-d
    python3 -B "$d/owners.py" work/ane-owners-c work/ane-owners-d --candidates
    python3 -B "$d/owners.py"
    python3 tools/run_tests.py --only tests/test_action_wire_asset_neighbors_115.py
    (cd "$d" && sha256sum -c MANIFEST.sha256)

The builds use vendored chrono 0.4.38 and the MIT allocator forwarding
probe, Rust 1.95.0 ThinLTO with overflow checks, one parser codegen unit
and two participant units with SLP disabled. Capstone decodes the x86-64
instructions. owners.json records the xrefs, target FDE/exception data,
unlinked model bytes, authentic relocations and comparison findings.
work/candidate-name.json and work/asset-name-placed.json are alternatives
for the same 0x44b7020 window. No registry or catalogue edit is included.
