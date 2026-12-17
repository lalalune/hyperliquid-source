# RE-009 #3923: bind the history tree split's five unresolved operands

Component: abci history retention; shared `rust-alloc` dependency evidence.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference checkout: `120f09890` (resumed worker 14 branch).
No gate, registry, first-party byte-count or whole-node identity claim.

## Missing proof and overlap

The earlier `RE-009-node115-abci-history-split-off` packet explicitly left
`NodeRef::split_off` at `0x4ca3ca0` unmatched in its compilation context.
`RE-002-i3929-sysroot-peer-relocations/comparison.json` subsequently reproduced
its 2,267-byte extent, but retained five unresolved operands (20 bytes):

| Body offset | Prior peer destination | Verified target destination |
| --- | --- | --- |
| 856, 1210 | `0x1ccf470` | `0x4ca3140` (`do_merge`) |
| 2159 | `0x5cd82e` | `0x9134be` (assertion text) |
| 2166 | `0x641fba8` | `0x649a5a0` (Location 1723:13) |
| 2234 | `0x641fa58` | `0x649a450` (Location 360:9) |

This packet resolves those five identities from freshly compiled Rust, rather
than adopting the peer placements. It rechecks the supporting merge and steal
bodies already covered by `RE-002-node115-btree-data-link`; those are **not new
windows**. The replay asserts the exact five differences from the older record.
Recent worker branches and existing packets were inspected before finishing the
resumed uncommitted work. Fetch attempts failed with `.git/shallow.lock` already
existing; no lock was removed. Latest locally available origin/main was
`120f09890`; overlap with newer unpublished work cannot be excluded.

## Reproduce

From repository root, with no arguments:

```sh
python3 research/work-items/RE-009-i3923-abci-rebuild-tree-split-closure/replay.py
```

The script resolves the repository from its own location, compiles twice into
fresh ignored `work/` directories, validates saved compiler bodies and report,
and executes only its own Rust boundary tests. No captured target execution,
network access, source downloads or binary transplantation occurs. At most two
codegen units/build jobs are used. Requirements: Linux x86-64, installed rustc
1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2), Python,
Capstone 5.0.7 and pyelftools 0.33. Exact flags, compiler output and input/source
hashes are in `comparison.json`; commands/results are in `offline.log`.
`probe.rs` is independently authored MIT build context using licensed Rust
standard-library BTreeMap. Its allocator adapter is reused unchanged from
`../RE-009-node115-abci-history-split-off/probe/alloc.rs` and hashed in the report.
There is no new Cargo graph or source implementation of private node code.

## Observations and comparison

All addresses are ELF virtual addresses. Actual decoded FDE extents and full
instruction decoding establish these bounded windows:

| Inferred compiler role | FDE start | Exclusive end | Bytes | Equal outside relocations |
| --- | --- | --- | ---: | ---: |
| NodeRef split_off | 0x4ca3ca0 | 0x4ca457b | 2267 | 2155 |
| BalancingContext do_merge | 0x4ca3140 | 0x4ca34f2 | 946 | 894 |
| BalancingContext bulk_steal_left | 0x4c90040 | 0x4c9037b | 827 | 763 |

The retention wrapper FDE `[0x4de4a60,0x4de509a)` directly calls the split helper
at `0x4de4ab7`; replay checks the actual five call bytes. The full bodies decode
without gaps and every immediate branch stays on a decoded instruction boundary.
Compiler symbols provide inferred role/type attribution; the caller edge provides
history-path evidence independently of catalogue ownership.

Both builds reproduce identical unlinked body bytes and relocation records.
The 4,040-byte denominator has 3,812 raw-equal bytes and 228 relocation bytes
(57 four-byte fields). There are zero wholly raw-equal bodies; three bodies are
equal outside relocation fields. Only object-emitted PC32/PLT32/GOTPCREL fields
with addend -4 are excluded. Each excluded field is independently bound: direct
calls reach one of the compared helpers; GOT slots have the required dynamic
symbol or RELATIVE destination; assertion bytes and all Location filename,
length, line, column and RELATIVE pointer records match compiled constants.
`compiler.bin` contains compiler-produced unlinked bodies, never target bytes.
`original-edges.txt` retains compact original instructions around the five gaps;
full transient disassembly is produced under `work/` by replay.

Positive controls: all 3,812 unmasked bytes compare; two independent builds;
all 57 operand destinations; nine Location references including repeated data.
Negative controls reject every individual unmasked byte mutation, every operand
mutation, an overlong body, changed assertion bytes, Location length/line/column,
filename and pointer addends, plus all five previous peer destinations.
The Rust test covers 15 sizes from empty through 1,024 rows, three unsigned key
bases, and six cutoffs per case (270 splits), checking exact lower/upper contents,
equality at cutoff, absent keys, high-bit/max boundaries and append/rejoin.
These are source-side semantics controls, not differential target execution.

## Validation and remaining gaps

Passed: `make doctor verify` (logs under `work/worker14/doctor-verify.log`),
`make reproduce` (`work/worker14/reproduce-split.log`), and the no-argument replay.
The latter compares complete compiled bodies, checks relocation/data identity,
rejects corruption, and runs one Rust test containing 270 boundary cases.
The coordinator owns full-suite/catalogue checks; neither is claimed here.

This is bounded dependency/call/data identity evidence. Internal allocator,
panic and allocation-error GOT destinations are checked as addresses, but their
complete implementations are not compared here; libc resolution remains external.
LSDA, full unwind metadata, complete context encoding, integrated retention
behavior and whole-ELF equivalence remain unproved. No actual linker placement
or raw-equal linked-body result is claimed. The original compilation-unit graph
is unknown. Next: close the retention wrapper's remaining destruction helpers
and unwind/data dependencies using the same exact-destination discipline.
