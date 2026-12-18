# RE-004 #3913: maximal-range capture split and result ownership

Component: fees. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `e2fdc2aafa92e627fe3f2b6241e9c4de3e2b3d45`; coordinator reference
inspected: `refs/remotes/coordinator/w11` (`d448906aa`). MIT independent source.
Unrelated untracked work was preserved on the existing branch. No networking,
captured execution, candidate execution, registry edits or gate changes.

## New bounded recovery

`split.rs` recovers the complete FDE at ELF VA **0x44ec410..0x44ec59f**
(399 bytes), conditional on helper contracts. The prior inclusive-range packet
identified this callee but left it opaque. It is absent from fee Rust code and
README recovery claims in both available snapshots; residual inventory entries
are address leads, not recoveries. Component paths and the empty seed-candidates
record were inspected. No inventory/literal analysis was changed or interpreted.

This fallback splits the **capture bounds**, not the three-word quantity range.
It reads a third argument in RDX: a 56-byte capture. The earlier adapter's
MAX-endpoint path preserves RDX but its standalone Rust declaration modeled
only two arguments. This packet establishes the callee's third-input use;
it does not revise or claim closure for that earlier candidate.

## Original observations

`observations.txt` is the complete compact original disassembly. `comparison.json`
records FDE/CIE bytes, call edges and actual RELATIVE relocation records.
Addresses are ELF VAs; replay translates them through ELF sections. The immediate
call is at 0x41cad77. Six checked edges trace this body back through quantity
traversal to the fee-solvency validator at 0x36a58d0, supporting fees allocation
despite the coarse residual inventory's ABCI bracket.

The inputs are output RDI, three quantity words RSI, and capture RDX. Capture
+0..31 is opaque; +32/+40 are unsigned low/high bounds; +48 is a direction
byte; +49..55 are uninterpreted copied bytes. The routine:

1. Checks `high - low` for underflow, then checks `low + ((high-low)>>1)`
   for overflow. Failures use separate indirect slots and location records.
   Given successful subtraction the addition cannot overflow: the midpoint
   lies between low and high. The second failure edge exists syntactically.
2. Passes a 136-byte frame to 0x3b917f0. Relative frame offsets are: quantity
   word 2 at +0; right capture at +8 (bounds midpoint/high); quantity words 0/1
   at +64; left capture at +80 (bounds low/midpoint). Right capture copies all
   seven trailing bytes. Left capture initializes only through its direction
   at +128; +129..135 remain uninitialized. The opaque words are copied to both.
3. Receives two 32-byte rows. Direction **equal to 1** prefers row 1; every
   other byte prefers row 0. If that row's full u64 tag equals 2, select the
   other row. Copy all 32 selected bytes to output.
4. For the discarded row, call the release slot only if its low-u32 tag is
   not 2 and its +8 word is nonzero. Arguments are discarded +16, discarded
   +8, and zero. Return the original output pointer.

`capacity`, `pointer`, `length`, `split_join`, and `release` are inferred role
labels. The bytes and call arguments are observations; source type names,
allocation provenance and helper semantics are not established. The join helper
is not assumed to preserve caller-saved registers or vector registers.

## Compiler comparison and checks

The no_std Rust candidate creates no Cargo graph and uses no assembly or target
byte transplantation. MaybeUninit preserves the observed partially initialized
left capture; the whole frame is never converted to an initialized Rust value.
Two sequential rustc 1.95.0 builds are identical. Full body extents are
**366 compiler bytes versus 399 original bytes**. No aligned-byte percentage,
mask or identity credit is claimed. `compiler.txt` retains the placed compiler
body, and `comparison.json` retains raw/bound hashes and all real relocations.
PC-relative records use S+A-P; absolute location records use S+A. Reversing the
bindings recovers every raw compiler byte. Target helper/data bindings are
explicit comparison premises, not independent helper reconstruction.

`transfer.py` is a finite acyclic symbolic transfer checker scoped to these
bodies, not a CPU emulator. It preserves symbolic low/high, quantity words,
opaque capture words, seven tail bytes and returned pointer/length payloads.
For each partition it compares target and compiler call states, initialized
frame bytes, output bytes, return pointer, stack restoration and saved registers.
It also checks those results against the separately stated frame/selection/drop
contract in replay.py. All 85 target and 83 compiler instructions are visited.
The syntactically reachable but infeasible addition-failure path is compared;
it is not claimed as a feasible input case.

675 partitions cover direction 0/1/255, each row tag 0/1/2/0x100000002/MAX,
and each row capacity 0/1/MAX. These include both preferred rows, both empty,
noncanonical high tag bits, zero capacity and nonzero capacity. This is bounded
symbolic evidence, not a universal proof over every input value. Nine independent
arithmetic cases include equal endpoints, odd distance, 0/MAX, MAX/MAX,
MAX-1/MAX and reversed bounds. They check the derived arithmetic contract;
no binary runs. Twenty-four corruption controls change capture/range operands,
midpoint arithmetic, panic edges, sentinel tests, output copying, release inputs,
call targets, return state and extents. Rejection includes unsupported-language
failures, not solely demonstrated semantic divergence. The complete independently
compiled candidate is the positive control.

An initial corruption probe set omitted direction=1 with preferred tag=2;
the preferred-sentinel mutation survived. Adding that missing boundary probe
made the control discriminate. This was a test fixture gap, not a target or
compiler mismatch; it is preserved here rather than hidden as an all-green run.

## Reproduce and validation

From repository root on the assigned Linux checkout, Python with Capstone and
pyelftools, binutils, installed rustc 1.95.0:

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-maximal-split/replay.py
sha256sum -c research/work-items/RE-004-i3913-fees-rebuild-maximal-split/MANIFEST.sha256
make doctor verify > work/w28-doctor-verify-final.log 2>&1
make reproduce > work/w28-reproduce-final.log 2>&1
git diff --check
```

Replay needs no arguments, authenticates the whole target, validates FDE bounds,
builds twice with the flags in comparison.json, compares transfer partitions,
runs controls and checks archived results against freshly generated output.
Only transient objects and generated results go under work/worker28/maximal-split.
`verification.txt` retains exact focused check output. Initial and final
`make doctor verify` and final `make reproduce` passed; full suite/catalogue
remain with the coordinator. Reproduce retained the original inventories unchanged.

## Assumptions and remaining gaps

Pointers/alignment, Rust aliasing/lifetimes and readable capture bytes must satisfy
the unsafe contract. The join helper must initialize all 64 result bytes, not read
the uninitialized frame tail, return normally, and not retain local pointers.
Its returned rows must obey the ownership contract required by the release call.
The target code alone does not prove these premises. Panic helpers are modeled
as nonreturning; unwinding, allocator identity and invalid-pointer behavior are
outside this work. No full function byte identity or whole fee-schedule result
is established. No gates change. Next recover join helper 0x3b917f0 and its
capture consumption, especially the deliberately uninitialized left tail.
