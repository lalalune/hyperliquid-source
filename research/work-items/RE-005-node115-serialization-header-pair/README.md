# RE-005 #3929 · BlockParent readers at 0x2cdc130 and 0x59d5ea0

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout 0c6e1315a4. Can a header with a QC or a timeout and
optional QC explain the different cleanup regions in these two readers?
The two-stage build below qualifies 0x59d5ea0 outside 16 relocation
fields. The lower reader remains open. Both original single-stage
probes miss the extent by three bytes. No helper credit or gate change.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools, rustc 1.95.0 (59807616e) and the locked datetime-decode Cargo
cache available offline, run

    p=research/work-items/RE-005-node115-serialization-header-pair
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/rebuild.py" > work/header-pair.log
    cmp work/header-pair.log "$p/offline.log"

The initial capture used the same script with --write. Static ELF and
unlinked object inspection only. No node execution. The script uses the
datetime-decode workspace and lock with repository chrono 0.4.38, the
signed-heartbeat fork, the timeout-inline-votes shim and vote sources, and
qc-inline-votes. It adapts the concrete vote probes to the generic Decoder
trait. The consumer in header.rs uses the same data model in both probes.
The upper probe outlines the address, vote and timed-map operations and
compiles the u32 decoder including its slow path within the header module.
These are experimental compilation boundaries. The compiler can infer
unwind properties of the local tag reader without an internal attribute.

The script records exact flags in build(). It emits Rust objects with
ThinLTO, 16 codegen units, opt-level 3, checked overflow and v0 symbols.
Disabling simplifycfg-sink-common is a probe setting. The default result
is retained by size and hash. Repeated probe builds must agree on all bytes
and records. bodies.bin holds the entire objects' two function bodies in
address order. records.json includes offsets, digests, displacements, source
relocations, call-site ranges and path sequences. No header bytes are
masked, placed, truncated or padded.

## Evidence

All addresses are ELF VAs. The script verifies both FDEs against the unwind
table, disassembles both callers and checks each E8 target.

| Caller and call site | Header interval | FDE | Target | Default | Probe |
| --- | --- | --- | ---: | ---: | ---: |
| 0x282daa0 at 0x282db3f | [0x2cdc130, 0x2cdc7d1) | 0x1198564 | 1697 | 1686 | 1700 |
| 0x5b56660 at 0x5b566ff | [0x59d5ea0, 0x59d6516) | 0x139e17c | 1654 | 1644 | 1657 |

The lower reader checks the accounting mode, overflow above UINT64_MAX
minus 20, the budget and remaining length above 19. The upper reader calls
0x581fec0. Both supply a 32-byte reader to a vector decoder, read a timestamp
then test a u32 against one and zero. Zero selects QC. One reads a timeout
before an optional QC. Other values refer to the 11-byte BlockParent names
0x60f7f5 and 0x938666 and the inclusive 0..1 descriptor at 0x451270.
Both optional decoders supply the 48-byte diagnostic
core::option::Option<node::consensus::types::Qc> at 0x5eb1f5 and 0x917451.
Their three fields resolve to the corresponding QC decoder, diagnostic
and range. The script checks the object literals and the target bytes.
Using a root RecordQc instead gave one non-field mismatch at +242 in the
upper option reader, the diagnostic length. Taking the Option reader's
address keeps the lower helper at 354 bytes instead of 338.

The seven LSDA call-site rows per function give four distinct landing pads.
Timestamp cleanup starts at 0x2cdc7af / 0x59d64f4. Parent cleanup starts
at 0x2cdc79c / 0x59d64e1. The lower parent row spans the tag call at
0x2cdc230. The upper row starts at 0x59d5faf, after the tag call at
0x59d5f80. The optional QC pads at 0x2cdc784 / 0x59d64c9 drop the live
timeout before joining parent cleanup. A second unwind in that drop reaches
panic_in_cleanup. A zero capacity skips vector deallocation. A nonzero
capacity is shifted left five before calling through 0x64df4a0.
The CFA programs match over 63 bytes each after the unwind-wave2 final
object padding rule. The raw LSDA bytes differ. Only the call-site rows,
their event groups, destinations in the CFG and action indices are compared.
Type-table and personality implementation closure remain open.

## Implementation and comparison of the initial probes

The path walk starts at entry and at each distinct landing pad. It follows
both outcomes of each conditional, retaining comparison immediates, branch
polarity, ordered reference roles and exits. It requires complete instruction
coverage and rejects cycles. It yields 34 lower and 16 upper normal traces,
plus 2 + 2 + 2 + 1 cleanup traces per body. These are syntactic paths.
The comparison omits register assignment, most data movement and arithmetic.
It proves neither path feasibility nor value equality. Name and range
references, calls, GOT slots and callback addresses are checked separately
at all 15 lower and 16 upper sites. Each one-bit field corruption, a change
from tag 1 to 2, and redirecting optional QC cleanup past the timeout drop
are rejected. No behavior fixture was executed.

The upper difference is particularly narrow. At 0x59d60b8 the target jumps
on nonzero capacity to 0x59d6179 to share the shift and move from r13.
The probe at +0x218 branches on zero to the epilogue, shifts and moves
locally, then jumps to +0x2e3. At +0x2d4 it reloads rdi directly where
0x59d616e reloads r13. The lower reader also differs in address load order
and register allocation. These differences rule out aligned credit.

Only equal-size helpers receive a byte comparison. The mask covers the
recorded four-byte PC32, PLT32 or GOTPCREL object fields with addend -4.
Eight of 17 helper comparisons qualify outside those fields, including
both DateTime and both optional readers, the lower u32, timeout and timeout
drop and the upper QC. None is counted again. The other nine extents differ.
The lower QC build outlines vote handling, and the upper tag reader is
177 versus 243 bytes. Recursive call, vtable, data and unwind closure
remain open. Header, address and hash names are inferred. Next test
whether a separately compiled parent error conversion shares the ordinary
vector drop while retaining distinct timestamp and parent landing pads.

## Instruction paths on af2f3f58c4

An additional comparison uses the same complete bodies and LSDA roots.
After the rebuild above run

    python3 "$p/paths.py" > work/header-paths.log
    cmp work/header-paths.log "$p/paths.log"

For each root, paths.py compares the sorted multiset of decoded instruction
sequences. It follows jumps, records the predicate outcome instead of the
conditional opcode, and substitutes checked roles for reference operands.
It retains operands of the remaining instructions. paths.log hashes the
canonical groups in root order. Repeated instructions on distinct paths
count separately. All 3,475 lower and 1,570 upper tokens agree under the
following additional rules.

- In the lower candidate map r13 to rbp, rbp to r15 and r15 to r13
  between the prologue and epilogue. Keep pushes and pops unchanged.
  Exchange the disjoint early tag and count stores. Move the input+7
  load past the two decoder updates and four other moves. Exchange the
  two final input load/store pairs at +15 and +19. Both pairs write
  through eax, which is dead at the vector call. Move the saved address
  store to result+0x123 earlier. Check for register interference and
  overlapping result writes across that interval. These rules assume
  valid, disjoint stack, decoder, input and output regions.
- On ordinary parent error the lower target reloads r15 from rsp+16
  before setting the output sentinel. The upper reloads r13 from rsp+8
  after testing capacity. Compare these with the candidates' direct
  reloads to rdi after the test. For nonzero capacity, the target copies
  the temporary to rdi after the shift. Both paths pass the same pointer,
  capacity times 32 and zero to the allocator. With zero capacity rdi is
  unused. Both temporaries are restored before return. The comparison
  checks the exact argument and return sequences around this substitution.

Changing each of four vector shifts from 5 to 4 or either of two stack
reload offsets by one byte per candidate preserves the earlier event
traces. The more detailed comparison rejects all twelve changes.
This is a syntactic comparison under explicit assumptions. It does not
test fault order, register liveness through unknown callees, unwinding
at runtime or branch feasibility. Neither unequal extent receives credit.
A grouped time/parent conversion in a separate trial produced six LSDA
rows instead of seven. Next test separate field cleanup with the parent
error reload retained before the deallocation block.

## Separate ThinLTO phases on dde745ba14

From the root, using the prerequisites above, run

    p=research/work-items/RE-005-node115-serialization-header-pair
    python3 -B "$p/split.py" > work/header-split.log
    cmp work/header-split.log "$p/split.log"

Initial export used --write. Use --register followed by make catalogue
to reproduce the single new entry in fp-serialization.json. split.py
uses the adjacent three-codecs packet's field and corruption checks.
The same header.rs and support libraries feed both build stages.
The first stage compiles node as a PIE-compatible rlib with embedded
bitcode, 16 codegen units and simplifycfg-sink-common=false. The second
links a four-unit consumer with ThinLTO and the LLVM option
max-phi-entries-increase-after-removing-empty-block=0. Both switches
are probes. No claim about original compiler arguments follows.
Only saved relocatable objects are compared. Nothing built is run.

Both clean builds agree on split.bin (lower then upper) and split.json,
including the unplaced fields and raw difference offsets. The FDE
ranges, caller checks, 63 linked CFA bytes, zPLR personality binding
and 48 parsed LSDA bytes per reader agree. Thus the seven call-site
rows match byte for byte in both cases. The event comparisons and
mutations from the original probes are repeated.

| VA | Raw equal | Equal outside fields | Result |
| --- | ---: | ---: | --- |
| 0x2cdc130 | 1317/1697 | 1313/1637 | 324 fixed bytes differ |
| 0x59d5ea0 | 1594/1654 | 1590/1590 | relocation-qualified |

At 0x59d60b8 the shared ordinary cleanup and at 0x59d616e the reload
now both agree. The 16 fields use the four-byte mask described above.
Each unplaced field is zero. The verifier checks the instruction, object
role, addend, position and target displacement, including both diagnostic
data objects, hash callback, duplicate timeout drops, dynamic slots and
_Unwind_Resume. One mutation at each of 1,654 target offsets fails,
as do truncation and changes to the CFA, extent and LSDA. No instruction
reordering, register renaming or placement enters this result.

Nine helper bodies qualify in the two builds. Both 115-byte hash
callbacks qualify here. See split.json for the remaining size and
body mismatches, including the upper address, vector, tag, timeout
and drop. The helper comparisons do not close their transitive calls,
allocator implementation, data, personality or vtables. Nothing here
adds helper or twin credit. In the lower reader the input+7 load still
precedes the cursor update, and the parent error reload follows the
capacity test. The next question is whether a cursor-first reader
and a transparent octet representation recover its instruction order.
