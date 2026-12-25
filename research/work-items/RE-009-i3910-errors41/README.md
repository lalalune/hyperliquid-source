# RE-009 #3910 · Storage error owners and point-reader cleanup

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF observations and compile-only Rust probes. Inputs are pinned in
[inputs.sha256](inputs.sha256) against `1bdddf242ac2536315b5dd94124278076208a1f1`
and the two named [tuple41](../RE-009-i3910-tuple41/) inputs staged alongside
this work. No inventory, registry, ownership or acceptance changes.

**All eight original indirect calls remain dynamic in the general case.**
[traits35](../RE-009-i3910-traits35/) already excluded them on particular
paths. This replay preserves those exclusions and their prerequisites. It
also traces a concrete post-poll Join error to its actual cleanup, identifies
the selected Rust constructors, and narrows six of eleven separate cleanup
sites on the checked paths. [records.json](records.json) retains both the
original sets and the conditional sets.

## Which state reaches each instruction?

| Original transfer | Established restriction |
| --- | --- |
| `0x38f5e86`, `0x44e0806`, `0x4e507a6` | The 11 observed unwrap failures borrow through Debug slot +24. Their unwind pads independently release the concrete object. The owning Debug slot +0 remains possible elsewhere. |
| `0x3d5628f`, `0x3d57b7e`, `0x3d87266`, `0x3da4c49` | The scanner yields outer zero or the pair (1,4). The live dynamic variant requires an active outer value and inner u64 ≥ 2 with low word 2. The payload-only helper relies on its caller for the outer test. |
| `0x2a97a5e` | The task output has a successful payload or missing (2,0). The old poll slot starts at 4. The Join report below is created after the task is polled, outside this slot. |

The [indirect dependency census](../RE-009-i3910-indirect-dep/) and
[earlier path verifier](../RE-009-i3910-traits35/verify.py) supply the
instructions, stage transitions and producer graph. Their record hashes,
all eight function hashes and transfer instructions are checked again.
The replay reads no mutable aggregate registry.

### A live Join report

1. At `0x2a191e0+0x18f` the future calls `0x2e4b3d0`. Tag 4 is pending.
   The low-word test against 3 at +0x21f takes the Join failure arm.
   `0x29b0880` receives the failed task and formats two arguments separated
   by `: `. Its argument pointer at +0x34 is RSP. The aligned arm in
   `0x2a02770` reaches `0x2a02000` and then `0x2a020b0`. Odd tagged
   literals would instead reach `0x2a02480` and table `0x6444be8` with
   drop `0x2a01850`. The nullable call at `0x29b0880+0x57` concerns the
   original task's payload. The freshly allocated owner is saved in R14.
2. After normal conversion, `0x2a191e0+0x2bd` writes (2,2,report).
   The two observed direct callers are `0x2a0c08e` and `0x2a27285`.
   The first forwards tag 3 at +0, byte 0x27 at +16, inner 2 at +24
   and the pointer at +32. A low byte and two overlapping four-byte
   transfers cover this pointer. A shifted overlap fails the control.
3. In `0x2a26d40`, copies through RSP+0x308, +0x220 and +0x137 deliver
   inner 2 and the pointer at +8 and +16 of the variant 0x27 argument.
   The selected arm of `0x1705060` formats the message at `0x174c930`.
   The existing [receipt behavior](../RE-011-i3922-receipt-block-read/)
   is a check on the branch. It gives RPC code −32603 with
   `Unexpected error (code=40001)`. Inner 1 would give −32005.
4. The normal call at `0x170514a` and LSDA cleanup call at `0x1705169`
   both take `0x17041e0`. The 0x27/2 guard loads the report at +16.
   The tail transfer at **`0x1704275`** follows the allocated object's
   own table `0x6444bb8` to **`0x2a01a40`**, the
   [String destructor](../RE-002-node115-hashbrown-anyhow-message-drops/).
   The exceptional edge covers formatting at +0xa5 and enters +0xfe.
   A second unwind at +0x109 has action 1 and lands at +0x116.

These conclusions require normal return through conversion and future
cleanup, preserved owned values, and an unchanged payload while formatting.
The first observer only establishes forwarding here. No claim is made for
all RPC errors, other callers, a panicking Join payload, or execution.

## Constructor and table evidence

The filters in [tables.py](tables.py) start from aligned zero-filled
48-byte ranges in `.data.rel.ro` with six R_X86_64_RELATIVE entries to
exact FDE starts. There are 7,112 overlapping candidates. The tested
compiler bodies give 46 borrow methods returning object+56, 46 matching
downcasts and 48 boxed methods. Intersecting the boxed selector with
the no-backtrace return leaves the same 46. The two excess boxed matches
are `0x6433050` and `0x6443ef0`. For every selected table the verifier
checks the 88-byte inner and outer dyn Error layouts, the Display
supertrait, the TypeId getters, rounded allocation size, normal and
cleanup free sizes, and a constructor's LEA, stack spill, allocation,
reload and store to the first word of the returned object.

Every table has one ordinary initializer. One also has an inline use at
`0x5a35f50+0x1db2` for a total of 47. The 46 tables have 34 distinct
first-method addresses and 20 distinct triples of downcast, inner and
outer identities. This is a conditional bound for ordinary non-context
objects with that section, relocation, method and layout shape. The
census cannot establish those premises for arbitrary pointers. It omits
different codegen or dispatch families, computed references and functions
outside the FDE survey. The search covers E8/E9, RIP-relative LEA and
RELATIVE data references using the pinned indirect-fp decoder.

For the six selected producer chains, each comparison follows one Rust
profile's actual ET_REL constructor reference to its table, six named
methods, two type getters and cleanup. The normal constructor and first
method results below give raw equal bytes and bytes checked outside the
compiler's four-byte fields. The full range is the ELF FDE and compiler
STT_FUNC extent. All unmasked bytes agree. Linked addresses are observed
from the verified image and retained as such. There is no blind placement
or additional byte credit.

| Type | Constructor | Table | Drop | Constructor raw, checked | Drop raw, checked |
| --- | --- | --- | --- | --- | --- |
| shlex QuoteError | 0x14cbe80 | 0x63fa258 | 0x14cb740 | 129/152, 128 | 57/72, 56 |
| std::io::Error | 0x14cc070 | 0x63fa3a8 | 0x14cb850 | 122/146, 122 | 74/101, 73 |
| String message | 0x14cc590 | 0x63fa198 | 0x14cb790 | 143/167, 143 | 91/114, 90 |
| String message | 0x4303220 | 0x6484648 | 0x3f46c90 | 143/167, 143 | 91/114, 90 |
| String message | 0x4ece2a0 | 0x649e478 | 0x4ecddc0 | 143/167, 143 | 91/114, 90 |
| Join String message | 0x2a020b0 | 0x6444bb8 | 0x2a01a40 | 143/167, 143 | 143/183, 143 |

The first five rows use the eight-unit opt-level 2 driver. The final row
uses the four-unit opt-level 3 driver. All six constructor and slot-zero
CFI and LSDA comparisons agree. At `0x1553950` and `0x14cbce0` only,
the selected compilation has four extra trailing DW_CFA_nop bytes.
The cleanup is checked separately from the successful owner drop.

The control at eight units and opt-level 3 changes I/O drop offsets
+0x17 and +0x3a from address to value loads. Its local payload helper is
206 bytes against 209 in #115. Its other 209-byte copy matches on the
allocation failure path. The selected opt-level 2 build gives 207 bytes
at both deeper helpers, which remain mismatches. No cross-profile result
is substituted. QuoteError, TryFromIntError and fmt::Error share the
152-byte constructor shape and the same drop address. Their type
identities distinguish them. Six String tables and six I/O tables each
select six distinct destructors. Type alone cannot choose a copy.

### Three ownership shapes

[slots.sh](slots.sh) replaces the structural report in copies of the
[iterator](../RE-009-i3910-slot-release/) and
[vector](../RE-009-i3910-slot-vector-release/) probes with the actual
vendored anyhow::Error. Both owned-buffer variants stay present. Each
probe follows the emitted relocation from walker to child.

* The 288-byte iterator and 48-byte error helper have zero unmasked
  differences at both opt-level 2 and 3.
* The wrapper model retains 40 differences in the 164-byte walker,
  including LSDA disagreement. Its 56-byte row helper matches. The
  94-byte parent differs in 18 unmasked bytes at opt-level 2.
* An ordinary tuple with both buffers, following the
  [ABCI row evidence](../RE-009-i3923-abci-slot-row-drop/), matches
  the 94, 164 and 56-byte chain at requested CGU counts 4, 5 and 8.
  Those settings yield the same archive hash. Padding differences are
  reported for each comparison in `slot_models`.

A different opaque owner and anyhow::Error coalesce to the same
eight-byte first-slot thunk in [driver.rs](driver.rs). This is a direct
counterexample to unconstrained receiver identification from any of
the three Debug drop bodies. The row type is a layout model. The
original native enum declarations are unknown.

## When the quote alternative can be removed

[paths.py](paths.py) traces both shlex item calls at `0x1541040+0x9d`
and +0x170. The default NUL policy is zero. The byte loop at
`0x5c67050+0x420` returns 0x8000000000000001 on an embedded NUL.
The collector sets the error flag, and `0x15b0450` returns the signed
minimum String sentinel. Rejecting that outcome requires a valid Rust
Vec/String capacity on the success path. The `neg`/overflow branches
select `0x14cca10` at `0x1502ad5` for copy and `0x1502f5a` for move.
Each edge is removed only within its checked caller context, and the
remaining earlier producer graph is traversed again.

* Copy validates the source with is_dir. The two direct-home copies
  have already passed is_dir or recursive creation on that destination.
  The other destination ends in the literal `EvmState` after the
  checkpoint directory and height. All cp flags and command tokens
  are NUL-free.
* Move requires successful metadata on the staged file. The three
  observed caller chains of the two slow saves carry the exact paths
  `/tmp/abci_state_bad_abci_digest.rmp` and `/tmp/abci_checkpoint.rmp`.
  The other two chains pass the first result of `0x38d8240` from
  `0x38d8100`, ending in decimal height plus `.rmp`. This distinguishes
  the state file from the adjacent status path.
* Successful validation or creation of the parent protects the prefix.
  The paths require ordinary Linux Rust filesystem semantics, no NUL in
  a path successfully used as a directory or file, stable initialized
  bytes and the observed caller chains. The short and long metadata
  branches reference the same 42-byte unexpected-NUL diagnostic.
  A valid parent alone cannot exclude the general case. An arbitrary
  final component containing NUL still selects QuoteError. Boundary
  controls for lengths 0, 1, 14–16 and 382–385 exercise this conditional
  model. They perform no filesystem or command operations.

The earlier 20 possible site-to-drop pairs become 14 under these
conditions, across 11 cleanup instructions. Only two of the six
reductions are in the previous Storage subset. The remaining four are
sibling users. The original eight open dependency sites do not gain
unconditional edges. The unspecialized sets and the separate Join
observation remain available.

## Reproduction

From the repository root, with the verified artifact, Python 3.12,
Capstone 5.0.7 and GNU coreutils, replay the records. The second
invocation additionally rebuilds the three constructor profiles and
seven slot probes into a new directory on Linux x86-64. It requires
the installed Rust 1.95.0 toolchain (LLVM 22.1.2) and GNU ar. The
scripts use one compiler process at a time and vendored Rust sources.
They never execute a generated or captured program.

```sh
p=research/work-items/RE-009-i3910-errors41
bash "$p/replay.sh"
nice -n 17 taskset -c 9 bash "$p/replay.sh" work/error-probe-new
```

The CPU number above is the permitted CPU used on Boat 09. Select an
available CPU if the host differs. [linux.log](linux.log) preserves
the fresh rebuild and full replay. [compiler.json](compiler.json) and
[slots.json](slots.json) retain the compiler bytes, symbol relations,
relocations, object hashes, frame and exception data. Their exact
regeneration is checked with cmp. [verify.py](verify.py) checks the prior
records, primary image and new observations. It retains 42 explicit
rejections, including cross-type and corrupted table, addend, body and
LSDA controls, plus the tag, overlap and path tests. No chain access,
network operation, source registry edit or whole-ELF claim is required.
