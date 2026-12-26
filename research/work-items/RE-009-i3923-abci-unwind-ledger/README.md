# RE-009 #3923 · ABCI unwind records for node #115

[ledger.tsv](ledger.tsv) covers all 2,392 first-party ABCI windows registered
at `0a2e547bad405efc428ad9bb1a245061f9e8e865`. The Linux x86-64 target
has SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
It is read as data only. No captured or rebuilt program is run.

| Result | Functions | FDE bytes | Exception table bytes |
| --- | ---: | ---: | ---: |
| Equal | 2,392 | 120,352 | 32,797 |
| Padding difference | 0 | 0 | 0 |
| Open | 0 | 0 | 0 |

All registered rows match exactly. The `--remaining` report contains only its header. A matching
exception table alone does not establish a matching call frame program.

## Scope and evidence

The denominator is the registry's node115 windows with component abci
and no dependency tag. It includes the new placement at `0x452aab0`.
Functions with no registration are outside this table. Since the 2,413
windows in #3923 at `118e985386`, [one registration](https://github.com/lalalune/hyperliquid-source/commit/2b3d87036f5a555937fc2973a76378b414117f8d)
added `0x2330440` and [22 changes of owner](https://github.com/lalalune/hyperliquid-source/commit/ce3a4eece8df73138f5535e61a81aa56102e4400)
moved ABCI windows to `l1-shared`. This leaves 2,392 windows.
Every selected extent must match a target FDE and the registered body digest.

1. The original bulk survey alone has 761 equal rows in this set. The
   repository's `tools/unwind_registry.py` imports that survey and later
   ledgers, checks their record digests against the target and gives
   2,191 equal, 16 padding and 185 missing results. Its evidence paths
   below research/work-items identify the winning sources.
2. [supplement.tsv](supplement.tsv) indexes 66 compiler records for 63
   of the unresolved starts in 47 packets. Each pointer gives the packet,
   zero-based record index (a dash for the top-level spot-user writer)
   and compiler-side field. The checker verifies the target SHA-256 and
   function digest and compares range, CFA program, CIE, personality,
   LSDA and type references. It uses the four-byte padding rule of
   `tools/unwind_compare_115.py`. This adds 52 exact results for missing
   starts and resolves two earlier padding differences. For `0x1f3d760`
   the earlier JSON restore build differs in range and LSDA, while the
   state JSON visitor matches. Both observations remain in the supplement.
3. [rebuild.py](rebuild.py) checks 21 functions from ten Rust probes. It selects the
   object function by extent and original unlinked body SHA-256 and checks
   its code against the target outside the object relocation fields.
   [frames.json](frames.json) records the parsed compiler fields.
   Twelve frames agree exactly. These are state setup, the vote collector,
   both vote steps, three apply callers, three table loads and two JSON
   readers. Nine differ in padding only. These are the weighted median,
   five set visitors, two list visitors and the table expansion helper.

4. The [HST restore packet](../RE-009-i3923-abci-json-hst/README.md)
   stores two compiler records after pointer placement. The checker
   compares the entire CIE, FDE and 400-byte exception section with
   the target for each of `0x4000c30` and `0x40fd150`. Each parsed
   exception table spans 397 bytes. The trailing three alignment
   bytes are verified but excluded from the totals above.

5. [writers.py](writers.py) rebuilds 11 serializer and three exchange
   frames from seven other probes. [writers.json](writers.json) includes
   the original exchange results as controls.
6. [copies.tsv](copies.tsv) links 16 additional starts to 14 independently
   checked originals. Seven use the compiler supplement, six the shared
   importer, two the user EVM row writer and one the metadata serializer.
   The 643-byte object for 0x51ae110 also matches 0x2774150 outside
   relocation fields. The two complete target frames match, and the
   original is independently verified by replies.json record 2.

7. [waves.py](waves.py) recompiles three underlying storage and ABCI
   probes and checks 12 frames from the first-party consolidation packets.
   [waves.json](waves.json) contains the compiler-side records.

8. [boundaries.py](boundaries.py) compares nine objects at the root,
   history and execution boundaries. Eight are exact. The publication
   helper at `0x5942b40` differs in frame padding only.

9. [readers.py](readers.py) compares five state writers, two sequence
   readers, one constructor and a list visitor. The list visitor is
   padding-only. The other eight agree exactly.

10. [pending.py](pending.py) builds two signer remap collectors, a
    pending ring copy, book flags and a spot state reader from four
    existing probes. The checker compares their [compiler records](pending.json)
    with the node and rechecks the original object and target body digests.
11. Three additional comparisons below use existing compiler records at
    the two history insert addresses and a set visitor.

12. [orders.py](orders.py) rebuilds two objects for five addresses.
    The history entry and its copy share a 476-byte body. The three
    ensure_orders instances share a 630-byte body. Each group must
    have one consistent compiler frame. The checker compares each
    address separately with its own relocation fields and unwind data.

13. [threads.py](threads.py) uses the line-count watcher (`watch`),
    state decoder (`load`), batch fold and parallel batch runner (`run`)
    probes. Only the two batch probes share a dependency build.
    Each probe writes its own objects. The checker requires the source
    packet, layout or variant, extent, object and target hashes, and
    relocation-qualified code before comparing the [frames](threads.json).

14. [replies.py](replies.py) rebuilds five MessagePack serializers
    and the order delay. The nested and buffered probes share a
    vendored Cargo target but have separate serializer sources and
    object directories. The metadata probe uses the same dependencies
    with its original rustc command. The float probes run their own
    build scripts in separate temporary directories. The delay uses
    the original harness with the repository's jem_abi allocator
    interface and 16 codegen units. [replies.json](replies.json) contains
    only the compiler frames and their bindings. Each must match the
    original probe's unlinked body hash before the checker compares it
    to the corresponding target. The packet's decoded target call
    frame instructions are never used to construct a compiler frame.

15. [spot.py](spot.py) builds the `named` and `apart` variants of
    [state-rmp-records](../RE-002-node115-state-rmp-records/README.md)
    with vendored dependencies at the original lockfile versions.
    The 1,093-byte body matches both 0x3bfed80 and 0x4d78c10. The
    1,143-byte body matches 0x27596a0. The same unlinked compiler
    frame must serve both named instances. The earlier p16 attempt
    differed by two bytes and is excluded from [these records](spot.json).

16. [sequences.py](sequences.py) uses the default and `agent-elements`
    variants of the agent MessagePack harness with 12 codegen units.
    A temporary copy uses vendored Serde 1.0.229 instead of 1.0.228,
    Chrono with std and serde, and jem_abi. It retains the packet's
    inline annotation. The pair at 0x41b97d0 must reproduce the original
    borrowed-pair object. The agent at 0x4147640 must reproduce the
    agent census body. Both [frames](sequences.json) are checked
    independently of those source digests.

17. [workers.py](workers.py) reproduces six [compiler records](workers.json).
    The quorum worker packet stores already placed code in bodies.bin.
    The checker uses its unlinked object bytes from census.json and
    verifies the placed file separately. The RawHash JSON decoder uses
    the staking build. The status drop and LtHash serializer probes
    retain their original source layout and codegen unit counts.
    The checkpoint collector and maintenance dispatcher both have
    four additional trailing DW_CFA_nop bytes in this build. Both
    have exact records from the alternate build in tail.json.

The worker replay uses the vendored Rust sources offline. Temporary
manifests select available dependencies, including anyhow 1.0.86,
Serde 1.0.229 and Chrono with the now feature. The quorum, cleanup,
LtHash and maintenance builds use the local jem_abi interface.
Each object must reproduce its original compiler body digest. The
verifier checks target bytes and relocation fields independently.

18. [state.py](state.py) compiles save and restore with one codegen
    unit and the periodic path pair with the statuses caller harness.
    Both save and restore reproduce the original objects using
    vendored anyhow 1.0.86 and jem_abi. The periodic build uses
    vendored Chrono, num-traits, autocfg and jem_abi. A compile-only
    LazyLock declaration keeps the original StaticConfig and AwsName
    layouts. The initializer is unreachable and supplies no runtime
    behavior.

The periodic packets record linked probes with emitted relocations.
The checker verifies the original linked hashes and clears only the
documented four-byte fields in those probes. Each new compiler object
must match that result and the relocation offsets and kinds. Object
addends are -4. Linked section addends can include an additional
symbol offset. The [frames](state.json) come from the new objects.
Both original periodic comparisons differ only in trailing frame padding.
The alternative layouts below give exact comparisons.

19. [lines.py](lines.py) uses the retained quorum serializer probe.
    Its temporary workspace resolves the eight registry dependencies
    from vendored crates at the locked versions. The two 281-byte
    functions have the same compiler body and frame. Both target
    bodies and their separate relocations must pass before the
    [two comparisons](lines.json) can count as exact.
20. [digest.py](digest.py) builds the 1,295-byte linked L1 digest
    function using the vendored BLAKE3 1.7.0 sources and the same
    x86-64 configuration as the LtHash tables packet. The build
    stops before linking. Its [frame](digest.json) and the two
    periodic frames each have four extra trailing DW_CFA_nop bytes.

### Unwind data coverage

[placement.py](placement.py) reconstructs 188 previously uncovered
data windows for 104 registered ABCI functions. The [placement index](placements.json)
identifies each compiler record, section, address, extent and offset in
[unwind.bin](unwind.bin). The data registry pins both files.

| New coverage | Windows | Bytes |
| --- | ---: | ---: |
| Complete frame records | 21 | 2,660 |
| Exception table pointers at FDE + 17 | 51 | 204 |
| Parsed exception tables | 95 | 5,187 |
| Frame search table entries | 21 | 168 |
| Total | 188 | 8,219 |

The replay checks the ledger, subtracts prior registrations in both
registries and takes payloads only from compiler evidence. A verdict
hash alone supplies no bytes. For normalized DWARF32 frames the
compiler range and frame program determine the header and length.
Link fields use the observed CIE, function and exception table
addresses. Search entries encode two signed offsets from the header
base in function address order. Table extents end at the last parsed
byte, excluding any following alignment.

A padding difference can supply a matching exception table or its
four-byte pointer, never the whole frame. Each proposed slice must
equal the node at its declared address. The checker rejects overlaps
and unsupported partial records. This does not change code coverage
or unwind verdicts. To refresh just this data registration in a
scratch checkout, run `python3 -B "$p/placement.py" --write` and
regenerate the packet manifest.

### Completing the registered intervals

[remaining.py](remaining.py) rebuilds the compiler records needed for
the last data gaps. The live tracker and the drain use a neighboring
height function. The live tracker keeps the two source configurations
and uses jem_abi. The enum builds retain either the full visitor group
or a single visitor with the height helper. Selecting a single visitor
lets the compiler emit it last. The address-map build recovers the
address-set writer at 0x415a7e0 and checks its object digest against
the shared source of the copy at 0x41730d0. The original ledger hash
alone could not supply the exception bytes.

The [nine records](remaining.json) reproduce each original compiler
body hash and compare every target independently. Eight supersede
padding differences. The ninth gives direct evidence for a copy
already marked equal. No frame padding is changed by the checker.

The union of old and new data windows covers every selected interval
in this registry snapshot. This includes 2,392 frame records
(120,352 bytes), 686 parsed exception tables (32,797 bytes) and
2,392 search entries (19,136 bytes). These totals describe covered
intervals, not bytes newly added by this PR. They exclude the shared
CIEs and unregistered functions. All 13 earlier padding differences now have exact alternate builds.

### Exact records for the last thirteen starts

[tail.py](tail.py) retains neighboring functions in temporary copies
of eleven probes. The [records](tail.json) cover thirteen starts.
The original objects remain padding controls. Each alternate build
must reproduce the original unlinked code digest, the complete
target extent and the code outside relocation fields. The ledger
also checks call sites, the full CFA program including all padding,
the CIE, personality and exception table. The two history insert
addresses must use the same compiler frame.

| Probe | Change in the compile-only copy |
| --- | --- |
| History insert | Retain a height helper in the L1 map module with 256 codegen units |
| Catch-up constructor, locus enum map and large list visitor | Retain one height helper in each driver |
| Field loops, LtHash tables and weighted median | Export a neighboring height helper in each library |
| Maintenance collector and dispatcher | Retain three height helpers in each driver |
| Replay publication | Retain two height helpers |
| Signer remap | Retain a height helper in the `other` module |
| Root reduction | Retain a height helper in the producer crate |

The maintenance, replay publication and root reduction builds use
the repository's jem_abi interface. The root reduction reuses the
linked digest probe's vendored BLAKE3 dependency. All comparisons
are static. Compiler output is never padded or trimmed for an exact
verdict. This closes the registered unwind comparison only. It does
not establish the complete component inventory or runtime behavior.

### Visitor, reduction and queue layouts

[layouts.py](layouts.py) rebuilds seven layouts for [18 addresses](layouts.json).
Each temporary build retains a neighboring height helper to change
where the compiler places the frame in the object. The checker uses
the original packet's unlinked function hash, checks all relocation
fields and compares each target frame independently. All copies in a
group must have identical compiler records. No frame bytes are edited.

| Build | Codegen units | Addresses |
| --- | ---: | ---: |
| Large and small set visitors | 1 each | 6 |
| Small thunk and second-wave list visitors | 16 each | 4 |
| Reduction node cleanup | 256 | 4 |
| Tracker option visitor | 1 | 2 |
| Replay drain | 2 | 2 |

The list probe uses the second-wave visitor source and the original
root-list compiler model. The reduction probe uses the vendored
jem_abi allocator interface. The placement index now points to the
exact records for these functions. The placed data bytes are unchanged.

### Four alternative object layouts

[alignment.py](alignment.py) rebuilds four functions whose earlier
compiler frames each had four additional trailing DW_CFA_nop bytes.
The [new records](alignment.json) retain the complete FDE bytes from
the alternate objects. Neither the length nor the frame program is
edited. The checker computes the CIE reference, initial PC and
exception-table displacement and compares every placed byte.
The earlier compiler frames serve as controls. Only the four trailing
bytes may differ between builds.

| Start | Build change in temporary directory | FDE bytes |
| --- | --- | ---: |
| 0x452aab0 | Retain a checkpoint height accessor in the adapter | 80 |
| 0x457cf60 | Retain a saturating height successor in the driver | 84 |
| 0x38d8100 | Compile the periodic harness with 64 codegen units | 68 |
| 0x38d8240 | Same periodic build | 68 |

All four unlinked function bodies reproduce the original compiler bytes.
The checkpoint Display relocation now names the function in another
adapter object. Before comparing roles, the replay requires exactly
one definition of that full symbol at offset zero in the corresponding
text section. The original placements, registry and earlier controls
remain unchanged. The alternative layouts do not change any acceptance gate.

### Checkpoint placement at 0x452aab0

[checkpoint.py](checkpoint.py) reproduces the 1,033-byte function
at `[0x452aab0, 0x452aeb9)`. The [compiler object body](checkpoint.bin)
matches 854 target bytes before placement. The [placed body](placed.bin)
matches all 1,033 bytes and decodes to 231 instructions. The frame's
range and exception table match. Its call frame instructions have four
additional trailing DW_CFA_nop bytes in the first build. The alternate
layout below reproduces the complete record exactly.

The probe models the output register with a mutable MaybeUninit buffer
and passes the four-word capture by mutable reference. The operation
writes its result directly to that buffer. This removes the control
build's four vector moves. This is a model of the observed interface,
not a claim about the original Rust signature, lifetimes or runtime
behavior. The guard and dependency choices below apply to both builds.

The [record](checkpoint.json) preserves 46 relocations in object order.
The verifier uses the prior step 2-b role bindings and drops the duplicate
panic call and three references inside the inlined reset. It adds the
worker reset call through the previously documented slot 0x64e61e0.
It checks each symbol, offset, kind, width and addend before placement.
For PC-relative fields it writes S + A - P. The GOTTPOFF load at +0x1c
relaxes to a local-exec move into the same register, r12, with TLS offset
-0x1130. The build computes the full placement before reading node code.
It decodes each operand and checks the complete body against the target.
This is a placement under the observed link layout. It does not establish
identity of every referenced callee or the whole executable.

[candidate.json](candidate.json) supersedes the prior unequal-length
candidate at the same registry ID. It keeps the old record under
`prior_candidate`. Only the new body contributes to aligned coverage.

#### Borrowed guard control

[blocking.py](blocking.py) compares two cleanup decisions requested
in #3923. The [new compiler object](blocking.json) is a partial result.
It remains a negative control and supplies no bytes for the placement.

| Build | Body bytes | Instructions | Worker reset during unwind | TLS panic call shared |
| --- | ---: | ---: | --- | --- |
| [Step 2-b](../RE-009-node115-i3923-step2-b/README.md) | 1,093 | 248 | inlined | no |
| Borrowed guard | 1,053 | 235 | separate call | yes |
| Explicit buffers | 1,033 | 231 | separate call | yes |
| Node #115 | 1,033 | 231 | separate call | yes |

The compile-only probe copies vendored Tokio 1.53.1 into a temporary
directory. It uses the available runtime features without signal or
process support, and parking_lot 0.12.3. It keeps the step 2-b queue
inlining directive and threshold 120. The temporary worker source
moves the original reset logic into one restore method. A borrowed
guard calls an outlined helper on unwind. The normal path disarms
the guard before invoking restore, so a panic during restore does
not run the guard again. No production or vendored source is edited.

The control offsets below are relative to the start of each function. The call
at +0x2a3 in the probe and +0x29f in the target has a landing pad
at +0x3d6 and +0x3c4, respectively. In both, runtime reset runs
first, then control joins the worker reset path before resume.
The direct work call has no landing pad. The probe jumps from
+0x3cf to the existing panic call at +0x1a1. The node jumps from
+0x3bd to +0x1a0. The checker verifies these branches, actual
relocation roles, exception table sites and target call destinations.

Four additional movups instructions at +0x309 through +0x317 copy
the 32-byte result from a stack temporary. The target passes the
output pointer directly. Stack offsets, register choices, frame
instructions and exception ranges still differ. These observations
are specific to this compiler build. Runtime behavior is untested.

The order build uses the original build.sh and sources. A temporary
manifest uses the repository's vendored Linux dependencies, including
libc 0.2.191, and jem_abi as the allocator interface. This differs from
the packet's registry lockfile. Acceptance requires the original
compiler body digest before comparing unwind fields. The history build
uses one codegen unit. Neither output program is executed.

### Collector and remaining copy checks

The [signer remap packet](../RE-009-i3923-signer-remap-collectors-115/README.md)
uses the first and second_set profiles for 0x2357040 and 0x5b7a830.
Only the latter frame is exact. The [pending ring](../RE-009-i3923-pending-ring-copy-115/README.md)
uses its payload_drop build. The [book flags](../RE-009-i3923-abci-book-flags-b-37bb4f0/README.md)
build keeps write_f64 inline in a temporary copy of the original RMP source.
The [spot reader](../RE-009-node115-spot-user-state-json-copy/README.md)
uses the main profile. For named model cases the symbol expression and
the complete compiler body digest must both agree.

The [history insert object](../RE-009-node115-abci-history-insert-frame/matched.json)
has an 88-byte FDE. Both 0x2dbe650 and 0x3cdba10 have an 84-byte FDE.
The verifier checks the unplaced code at each address and resolves the
CIE, function, personality and exception pointers separately. All 76 bytes
of the compiler exception section match at both locations, including
alignment after the 73 parsed bytes. The four trailing frame padding
bytes keep both rows out of the exact column.

For 0x450e950 the checker reuses the compiled set model selected by
0x450eb50 in [the original packet](../RE-002-node115-elf-root-sets/records.json).
It verifies the 503-byte object against the new address and compares the
compiler frame directly. These three rows do not inherit a verdict
through copies.tsv.

### Sequence builds and the slow constructor

The [slow constructor](../RE-006-i3911-transport-dec24-slow-engine-constructor/README.md)
at `0x5649680` matches a 1,899-byte object function and a 157-byte
exception table. The two [tracker readers](../RE-009-node115-abci-hst-visit-seq-variant/README.md)
at `0x483ea30` and `0x483f2a0` share a body. Each target is checked
separately. All matching compiler functions in a build must agree on
the frame. This does not identify a unique generic type.

The [first writer harness](../RE-002-node115-state-sequence-writers/README.md)
uses exchange mode and six codegen units. The [second](../RE-002-node115-state-sequence-writers-b/README.md)
uses its original patch in trade mode with six and four units. Temporary
copies use the vendored anyhow 1.0.86 and rmp-serde 1.3.0 sources and
the original inline setting for the length-less buffer constructor.
The three profiles cover `0x2200060`, `0x2263480`, `0x417a2c0`,
`0x2221cf0` and `0x52971d0`.

The [list visitor](../RE-002-node115-elf-root-lists/README.md) at
`0x3d68d40` matches the 408-byte body in the large payload build.
The original build differs in four frame padding bytes. The alternate
list build in tail.json supplies the exact result.

### Root, history and execution helpers

The three [root bridges](../RE-009-node115-abci-hash-batch-identity/README.md)
at `0x2bb37c0`, `0x548d8c0` and `0x548dad0` share a 515-byte compiler body.
The two [history functions](../RE-009-node115-abci-end-block-history/README.md)
at `0x5a03fa0` and `0x5a046f0` have identical unlinked bytes. Their recorded
Rust symbols select the corresponding objects before comparison.
All five frame records match at their respective addresses.

The [execution probe](../RE-009-node115-abci-execution-edges/README.md)
adds both publisher closures, the block depth destructor and the
publication helper. The verifier checks the allowed TLS relaxation
on the 24-byte destructor. It rechecks every original body slice and
target digest, including the helper with the padding difference.

The build uses the existing vendored dependencies from waves.py
in a temporary Cargo home and a disposable copy of the root harness.
The execution probe shares that build's allocator and anyhow 1.0.86.
The historical maintenance workspace requested anyhow 1.0.105.
Only objects that reproduce the stored compiler body digest qualify.
The source packets, their locks and the registered windows are untouched.

### Replaying the consolidated functions

The [Wave 9 census](../RE-001-node115-first-party-wave9-consolidation/census.json)
supplies nine starts for state loading, serialization, saving and pruning.
The [Wave 5 census](../RE-001-node115-first-party-wave5-consolidation/census.json)
supplies three formatter starts. Their source packets embed the Rust
programs in verify.py. The replay calls their compile functions in a
temporary workspace. It uses local paths for anyhow 1.0.86, tikv-jemallocator
0.6.0 and the allocator's build dependencies. These are reproducible build
inputs, not claims about the exact versions in the original executable.

Each selected object function must have the recorded length and
unlinked body digest. Multiple candidates with that digest must agree
on the frame. The checker compares the code against the target outside
the compiler's relocation fields and checks allowed linker relaxations.
The ledger separately verifies the source slice in bodies.bin, the two
body digests and the complete target extent before comparing unwind data.
Sharing a compiled body never removes the per-address target check.

### Serializer builds and exchange cleanup

The six RE-001 residual writer probes share the locked TWAP writer
dependencies. The stock build covers oracle snapshots, spot metadata
and JSON. The isolated marker conversion and outlined f64 writer
settings reproduce the user EVM and funding guard build scripts in
temporary source copies. Each selection requires a unique object function
with the recorded unlinked body SHA-256, a complete target FDE of the
same length and code agreement outside the object relocations.

The [exchange probe](../RE-009-i3910-storage-exchange-abci-hash-wave3/README.md)
matches the complete 2,491-byte function outside relocations at each of
`0x269a1b0`, `0x4e34320` and `0x4e34ce0`. The original cleanup range
leading to landing pad +2485 starts at +2467. In the node it starts
at +2449. Both end at +2477. The 18-byte difference includes the call
to drop HashRes at +2457 in the compiler object.

For a controlled second build, the result's Parts variant uses
`Vec<(String, SlotInner)>` in place of `Vec<(String, String)>`.
SlotInner is the same probe's String wrapper with a destructor that
can unwind. The unlinked function bytes retain their original digests.
Only the second build matches all six unwind fields at all three starts.
This demonstrates a cleanup constraint. It does not identify the native
field type or prove equivalence of the called destructor.

### Checking a copy

The [copy survey](../RE-001-node115-exact-copy-registration/README.md)
records the original compiler slice for both strict copies and copies with
different referents. The checker requires a direct link to the original,
reads the unplaced body and verifies its SHA-256. That body must match both
complete target extents outside the survey's relocation fields. A record
with filled fields must point back to its compiler input.

The original must already have an exact compiler comparison from the named
source before any copies are considered. The checker compares all six
parsed frame fields at both addresses, including the exception table and
the referenced types. A padding-only match is insufficient. This establishes
unwind equality by transitivity. It does not establish that the two functions
call identical helpers or have equivalent behavior.

### Replaying additional compiler records

For the seven `models/unwind` rows, the compiler frame belongs to a
model shared across one or more addresses. The checker hashes the
model's slice of bodies.bin and requires the recorded source digest,
the target extent and a consistent verdict across all matching models.
It never chooses a model by looking for a matching unwind program.

Fourteen rows preserve complete binary records. Six store an unplaced
FDE and CIE without an exception table. Three store the placed FDE
with its CIE. Two sequence writers also preserve their placed exception
tables. For the root digest and both end-of-block root selectors, the
checker resolves the function, CIE, LSDA and personality references
using the original object records. It compares the complete records
and exception bytes against the authenticated ELF. Packet fields that
contain only a target frame cannot supply a compiler comparison.

### Resolving repeated bodies

The two JSON readers use a single Rust symbol from the quorum packet.
The verifier selects it using that packet's symbol pattern and the
unlinked body digest. It compares the frame separately at each target
address. Both 253-byte exception tables match. The three table readers
share unlinked bytes but call different scan shims. The verifier follows
each shim's relocation to its external scan symbol before selecting the
compiler frame.

The quorum probe uses a temporary copy of its workspace with path
overrides to vendored crates. The new offline lock must keep the original
package names, versions and dependency edges. This checks the dependency
graph, not the provenance of the crate archives. No original lockfile is
changed. The other probes reuse their packet build functions or scripts.

Each start counts once. An exact comparison takes precedence over a
padding difference or other mismatch. Open means no complete record was
found in these sources. FDE and LSDA sizes follow the shared checker.
They do not include shared CIE or search-table bytes and are not a claim
of unique file coverage. The data and code placements are listed separately above. No acceptance gate changes.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0, Cargo and the
repository's Python dependencies installed, run

```sh
p=research/work-items/RE-009-i3923-abci-unwind-ledger
python3 -B "$p/rebuild.py"
python3 -B "$p/writers.py"
python3 -B "$p/waves.py"
python3 -B "$p/boundaries.py"
python3 -B "$p/readers.py"
python3 -B "$p/pending.py"
python3 -B "$p/orders.py"
python3 -B "$p/threads.py"
python3 -B "$p/replies.py"
python3 -B "$p/spot.py"
python3 -B "$p/sequences.py"
python3 -B "$p/workers.py"
python3 -B "$p/state.py"
python3 -B "$p/lines.py"
python3 -B "$p/digest.py"
python3 -B "$p/blocking.py"
python3 -B "$p/checkpoint.py"
python3 -B "$p/alignment.py"
python3 -B "$p/remaining.py"
python3 -B "$p/layouts.py"
python3 -B "$p/tail.py"
python3 -B "$p/ledger.py"
python3 -B "$p/ledger.py" --remaining
python3 -B "$p/placement.py"
python3 -B tools/run_tests.py tests --only tests/test_abci_unwind_ledger_115.py
```

The first fifteen commands compare rebuilt objects with frames.json,
writers.json, waves.json, boundaries.json, readers.json, pending.json, orders.json, threads.json, replies.json, spot.json, sequences.json, workers.json, state.json, lines.json and digest.json. The sixteenth checks the partial checkpoint object. The seventeenth verifies the exact placement. The eighteenth verifies the alternative layouts. The nineteenth verifies the nine remaining compiler records. The twentieth verifies the visitor, reduction and queue layouts. The twenty-first checks the last thirteen frames. The twenty-second compares the live registry and evidence with the committed table.
The tests keep the snapshot membership fixed across later owner moves.
For an intentional refresh, use `rebuild.py --write` and the `--stdout` options of writers.py, waves.py, boundaries.py, readers.py, pending.py, orders.py, threads.py, replies.py, spot.py, sequences.py, workers.py, state.py, lines.py and digest.py to refresh the corresponding records, then
`ledger.py --write`, update summary.json from stdout, review any new
evidence and regenerate the manifest.
