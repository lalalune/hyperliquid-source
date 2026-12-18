# RE-012 / #3921: complete spot-response row filtering and ownership

Component: info-api. Worker 41, new packet only, no gate request.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference: `32d4ba6fa` (fresh `origin/main`, branch `codex/verified-round5-41`).
Pre-commit main refresh: `988275069`; no overlapping helper packet found.
Static target inspection; only independently authored Rust is executed.

## Gap and overlap

`RE-012-i3929-spot-state-reply` pins the calls into `0x294cc60` and two
zero comparisons, but leaves portfolio-margin behavior outside its scope.
This packet resolves the entire 584-byte filter helper, including both input
representations, all payload fields, rejected-row ownership, NaN behavior,
margin-presence predicates and termination. This is distinct from this worker's
previous subaccount constructor, unwind and spot-state destructor packets.
`research/catalogue/seed-candidates.json` has no inferred seeds; searches of
packet READMEs and `research/byte-windows.json` found no complete comparison
of this function. No inventory or literal interpretation is added.

## Evidence

Unrebased ELF VA `0x294cc60..0x294cea8`, actual FDE `0xd71b4c`, no LSDA.
The replay independently verifies the FDE from `.eh_frame` and resolves virtual
addresses through ELF load segments. `raw.txt` retains bytes for every one of
141 decoded instructions, including padding within the FDE, with no trailing
spaces. `observations.json` records the exact FDE/CIE, complete-body digest,
all 18 direct branch edges, caller xrefs and calls. There are no normalization
masks. Adjacent `int3` bytes at the exclusive end are excluded.

Both caller sites `0x236b523` and `0x236b7f2` belong to the collector FDE
starting at `0x236b500`. The earlier producer packet connects that collector
at `0x296a9f2` to the spot response constructor. The two caller bytes are
rechecked here; the complete constructor and collector are not re-proved.

### Two input representations, one 128-byte payload

The input's dword tag 2 selects a ring. Other tags call the traversal helper
`0x244a820`; that helper's internals remain opaque. The ring descriptor has
capacity at +8, backing pointer at +16, head at +24 and remaining count at +32.
Remaining zero terminates without touching backing storage. Otherwise the
helper reads the old head, updates head to `head+1` or zero at the capacity
boundary, and decrements remaining **before** inspecting the row.
Each ring entry is 136 bytes: an ignored 8-byte key and a 128-byte payload.
The traversal call returns a payload base and an index scaled by 128. A null
base terminates. Both paths test payload word 0 against niche 2 and terminate
without freeing a name or reading a subsequent row when it matches.

All 16 payload words are loaded and retained outputs preserve all 128 bytes.
The source model's shape and field mapping are:

| Native payload offset | Rust word | Observed role |
|---|---:|---|
| +0 | 0 | niche/discriminant; 2 means termination |
| +0x10 | 2 | first nonzero presence predicate |
| +0x30 | 6 | second nonzero presence predicate |
| +0x40 | 8 | third presence predicate, **low bit only** |
| +0x50 | 10 | name allocation capacity/byte count |
| +0x58 | 11 | name allocation pointer |
| +0x68 | 13 | first binary64 balance |
| +0x70 | 14 | second binary64 balance |
| +0x78 | 15 | carried through, not a filter input |

The balance names `total`/`hold`, name descriptor and margin-role attribution
come from the existing producer/serializer packets; this packet establishes
numeric offsets and ownership independently of those nominal names. It does
not assign individual semantic names to the three presence fields.

### Exact retention and release predicates

A row is retained if either binary64 balance is unequal to zero, either whole
presence word is nonzero, or the low bit of the third presence word is set.
The two `UCOMISD` instructions each have both `JNE` and `JP` edges to retention:
**NaNs are retained**, including signaling-NaN bit patterns under ordinary
masked floating-point exceptions. Both signs of zero are rejected unless a
presence predicate retains the row. Nonzero subnormals and infinities retain.
The final word (`entryNtl` by earlier attribution) has no effect on retention.
The presence tests do not inspect associated numeric payload values.

Rejected rows release the allocation at payload +0x58 only when capacity at
+0x50 is nonzero. The allocator receives `(pointer, capacity, EDX=0)` via GOT
`0x64df4a0`, an actual R_X86_64_RELATIVE relocation to `0x635de30`. Then the
helper loops to consume another row. Kept rows transfer the complete payload
without allocation/free calls. Termination writes only word 0 = 2 to output;
other output bytes are unspecified. No input container backing allocation is
released by this helper. There are exactly two call instructions in its FDE.

## Independent source and comparison

`model.rs` is independently authored MIT Rust, not inferred source copied from
a decompiler. It implements the complete filter loop and ring advancement,
using a 128-byte raw row plus explicit tree-next and release callbacks. These
callbacks preserve unresolved operations as dependencies rather than inventing
tree or allocator behavior. Release events are logged; model tests do not free
raw addresses. Consumed ring descriptors are bit copies, and no inference about
the Rust nominal ownership type is made from that model representation.

This is a **source-backed semantic/layout comparison**, not a compiled-byte
match. The replay checks 94 instruction/operand anchors spanning both input
paths, predicates, copying, ownership and return, all direct branch targets,
and complete saved disassembly. The native stack scratch layout is not the
model ABI. Two fresh optimized Rust 1.95.0 object builds are compared to each
other for reproducibility; no object bytes are transplanted or claimed equal
to target code. No Cargo graph or dependencies are needed for this standalone
standard-library model.

Seven Rust tests cover 968 pairs of IEEE bit patterns/presence combinations,
ignored payload fields, odd/even low-bit flags, empty ring, wraparound,
zero-capacity rejected name, ordered releases, retained-name transfer, niche
termination after consumption, full payload preservation and tree callbacks.
The floating-point oracle classifies bits independently of the model's floating
comparisons. Twelve native instruction mutations must fail semantic checks
before the saved hash comparison. Seven source mutations are freshly compiled
and must exit specifically with Rust test-failure code 101; signals or timeouts
are not accepted as successful negative controls.

## Replay and results

From repository root, no arguments, no tracked-file writes:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-ownership-spot-filter/replay.py
```

Requirements: Python 3, Capstone 5.0.7 x86-64 detail mode, pyelftools, repository
`tools/fde_extents.py`, rustc 1.95.0 (59807616e). Exact compiler arguments are in
the replay: edition 2024, crate-name spot_filter, library object, opt-level 3.
Builds and mutation diagnostics stay under ignored `work/worker41-round5/`.
`offline.log` contains the successful default replay, two-build SHA-256 and
seven passing tests plus all negative controls. Optional `--record` records
only observations/raw text during evidence authorship.

`make -j2 doctor verify` completed with exit 0; the retained verbose log is
`work/worker41-round5/doctor-verify-final.log`. Doctor reports analysis ready,
exact rebuild not ready (Ghidra and Rust 1.94.1 unavailable; this packet uses
installed Rust 1.95.0). Verification authenticated artifacts/imports and checked
9,951 packet manifests / 72,233 entries, reporting 2,651 grandfathered absent
file rows. The first controller invocation returned exit 1 despite its log
ending in successful verification without a failure diagnostic; the explicit
exit-status repeat above succeeded. No failure was bypassed.
`make reproduce` was not run: no inventory/literal analysis changed or was
interpreted by this packet. Full suite/catalogue are coordinator-owned and not claimed. No changes to
source integration, registries, generated files, earlier packets or gates.

## Remaining gaps

No full function compiler-byte identity or component equivalence. Traversal
helper `0x244a820`, allocator internals, transitive unwinding and container
destruction remain open. There is no target execution, nominal-type recovery,
validation of invalid ring descriptors or claim that all API paths are read-only.
The Rust model assumes valid ring metadata and callback contracts. A next
bounded question is the traversal helper's node/index/termination contract,
which would replace the remaining tree callback assumption with target proof.
