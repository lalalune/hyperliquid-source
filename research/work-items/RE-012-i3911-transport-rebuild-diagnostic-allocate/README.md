# RE-012 #3911: chunk-write oversized-length diagnostic allocation

Component: transport; a shared diagnostic constructor reached from chunk-write.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit and exact focused catalogue/component records are in
[inputs.json](inputs.json). No generated files, registries or gates changed.
Status: independently authored Rust recovery plus complete-body comparison
and bounded static behavioral checks, **not function byte identity**.

## New result and ownership

The complete constructor at ELF VA **0x4ece490..0x4ece528** (152 bytes) was
not registered in the inspected snapshot. It is distinct from the previously
recovered 72-byte-object constructor 0x4ece530, destructor 0x4ecde40, and
projection 0x4ecdf60. The nearby constructor at 0x4ece5e0 belongs to different
callers and is not claimed. Overlap review covered the transport registry,
exact-copy registry, chunk-write, client-deadlines/connector-children,
TCP formatting-link, diagnostic-drop and checkpoint diagnostic-construct
packets. Seed candidates contain no inferred address seeds.

At 0x5ab5f8d the chunk-write FDE shifts the saved R12 value right 32 bits.
Zero skips the diagnostic call; nonzero calls 0x4ece720 at 0x5ab5f96.
The wrapper calls this constructor at 0x4ece734 after obtaining a 48-byte
value. Replay decodes both complete caller FDEs to validate the two call
boundaries, and records the short guard. The source-facing interpretation
is an oversized encoded-frame length error; the directly observed condition
is the high word of R12 being nonzero. No claim about all R12 producers is made.
This is a dependency helper allocation to transport, not proof of original
first-party crate ownership or recovery of either full poll function.

The constructor places table address **0x649e4a8** followed by the 48 input
bytes into a **56-byte**, 8-aligned object. It calls the allocation slot with
size 56. A nonnull result receives all seven words and is returned. Null
calls the allocation-failure slot with arguments (8,56); it cannot return
normally (UD2 follows). If that call unwinds, only a low-32-bit input tag of
2 triggers cleanup of the following 40-byte field, then the original
exception resumes. High tag bits neither enable nor suppress that cleanup.
The real LSDA covers failure-call ingress with action 0; the nested cleanup
call has action 1 and a second landing pad calling the termination helper.
These are static call-site facts, not observed captured exceptions.

## Implementation and raw comparison

[recovery.rs](recovery.rs) uses a C-layout seven-word object, a six-word
owned trace with Drop, and explicit allocator/failure/cleanup contracts.
It is a standalone MIT probe, not a new crate, production integration or
copied dependency source. No Cargo dependencies or fabricated lockfile.
Rust 1.95.0 with `--edition=2024 --crate-type=lib --emit=obj -O
-C panic=unwind --crate-name=diagnostic_allocate_probe` builds twice
sequentially with identical object SHA-256. The complete compiler STT_FUNC
is **153 bytes**; **0/1 compared complete functions are raw equal**.
No truncation, padding, address placement or byte normalization is applied.

The initial independent stores are reordered; source loads the external table
through a GOT relocation where target forms its local address. Source's
six-byte GOT cleanup call replaces target's five-byte direct call. This
moves subsequent instructions and the second LSDA landing pad by one byte.
[observations.json](observations.json) retains both complete body hex strings,
hashes, instruction streams, all six source RELA records, target resolved
slots, FDEs, caller edges and both decoded LSDA call-site tables. External
source names are bound to explicit target roles; target slots and actual
R_X86_64_RELATIVE addends remain checked, not erased. The table's first slot
resolves to 0x4ecdd70; no standard Rust vtable size/alignment header is assumed.

The replay walks decoded instructions over bounded synthetic inputs, models
stack/object bytes and register widths, and abstracts external calls by
explicit contracts. Allocation returns null or synthetic valid storage;
failure unwinds; nested cleanup either returns or enters the recorded action-1
landing pad. It checks field copies, guards, call arguments, untouched output
canaries, exception preservation and normal-return callee-saved registers.
All 162 target/source path cases agree (nine tag words, six payload patterns,
three helper outcomes). This is a bounded static instruction calculation,
not captured-code execution or a full personality/unwinder implementation.
Action-1 dispatch is supplied as an assumption for the double-unwind case;
type/action-chain interpretation and its personality implementation remain open.

The compiled Rust test separately checks 108 success/failure cases, including
forced unwinding from the authored failure stub, exception identity, exact
object fields, layout and cleanup order. It does not deliberately trigger a
process abort or execute the captured helpers. Tags include 0,1,2,3,255,
u32::MAX, u64::MAX, 0x100000002 and 0x200000000; payload patterns cover zero,
one, 31/32/63-bit boundaries and all ones. These are synthetic fixtures.

All **315 corruption controls** fail as required: one low-bit mutation at
each of 152 target and 153 source byte positions, six source relocation
redirections, and four semantic changes (allocation size, failure alignment,
failure size, cleanup tag). Byte controls compare exact decoded fingerprints;
semantic controls exercise the abstract path checks independently. These
controls do not mutate the captured artifact.

## Reproduce

From repository root, Linux x86-64 with rustc 1.95.0, Python, Capstone and
pyelftools installed:

```sh
python3 -B research/work-items/RE-012-i3911-transport-rebuild-diagnostic-allocate/replay.py
(cd research/work-items/RE-012-i3911-transport-rebuild-diagnostic-allocate && sha256sum -c MANIFEST.sha256)
git diff --check
```

No required arguments. `--record` explicitly regenerates observations;
normal replay checks exact equality. The full artifact digest and the three
necessary parser source hashes are pinned in inputs.json. No historical Git
objects, network, changing whole catalogue or whole crate are required.
Temporary objects and authored test executable stay under ignored work/.
Builds are sequential (at most one build job).

Path-independence was checked from `/home/user/jobs/2/work/w8-isolated-a`
and `/home/user/jobs/2/work/w8-isolated-longer-path-b`. Each isolated root
contains only this packet, the artifact and the three pinned parser sources
under their original relative paths; run the same no-argument command there.
Both reproduced identical observations, including compiler-object hashes.

## Verification and limits

`make doctor`, `make verify`, `make reproduce`, focused replay, both isolated
replays, manifest verification and whitespace checks passed; see
[verification.txt](verification.txt). Verbose repository logs remain under
work/. Full-suite and catalogue validation belong to the coordinator.
The first development assertion incorrectly expected the table's first slot
to be 0x4ece150; inspecting its actual relocation showed 0x4ecdd70. The next
assertion incorrectly required cleanup-only action 0 for nested unwinding;
the real target and source tables both use action 1 there. Both mistakes
were corrected against raw target data; controls remain enabled.

Assumptions: valid readable uniquely owned trace storage, nonaliasing allocated
output, a nonunwinding allocator, and the declared external helper contracts.
Diagnostic/trace/helper role names are inferred. Invalid pointers, original
source types, allocation implementation, helper equivalence, full unwind
personality/type/action semantics and whole-poll state invariants remain open.
The selected constructor is fully decoded, but no whole-module function
coverage denominator, linked ELF identity or gate advancement is claimed.
Next: bind the allocation-failure and action-1 termination helper semantics,
then integrate the constructor into the complete chunk-write comparison.
