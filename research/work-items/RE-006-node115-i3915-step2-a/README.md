# RE-006 · #3915 · Per-maker fill-side construction

Linux x86-64 node #115, orderbook, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original checkout `73eb63e2fdfedda0ee6f19f0279163ceaad502af`.
Issue [lalalune/hyperliquid-source #3915](https://github.com/lalalune/hyperliquid-source/issues/3915).
MIT. All changes are local to this packet.

**Three complete Rust side constructors match after placement.** The two
timed copies each resolve 36 previously unequal bytes in 18 stack operands.
The third is a distinct, shorter instantiation in the central step.
No credit for the enclosing steps or their other callees. No gate requested.

## Reproduce

Run from the repository root with the installed Linux x86-64 rustc 1.95.0
(59807616e, LLVM 22.1.2), Python 3.14.10, Capstone 5.0.7 and pyelftools 0.33.

```sh
set -eu
p=research/work-items/RE-006-node115-i3915-step2-a
python3 -B "$p/verify.py"
rustfmt +1.95.0 --edition 2021 --check "$p"/*.rs
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) verifies the capture before reading its code. It
builds the earlier error pattern once and the current version twice in
fresh directories under `work/i3915-step2-a`, serially on one CPU. The
verifier checks the complete selected objects for repeatability and compares
regenerated packet outputs byte for byte. Initial generation used `--write`.
No dependence on the live shard set, checkout HEAD, or uncommitted changes.
The historical control is bound by its compiled-body hash.

## Evidence

Change types: non-ui

Test results: [offline.log](offline.log) records exact compiler inputs,
versions, hashes, build outcomes and checks. The coordinator owns the
shared make targets. No network or captured process was used.

Proof of change: [records.json](records.json) records actual ELF FDEs,
caller instructions, raw target and Rust bodies, compiler relocations,
placement inputs, placed bytes, the earlier residuals and corruption counts.
[bodies.bin](bodies.bin) contains unplaced compiler output only.
[candidates.json](candidates.json) retains the three unplaced comparisons.
[placed.bin](placed.bin) concatenates the output of the placement calculation
below. [placed-candidates.json](placed-candidates.json) supplies the same
three IDs with that output, retaining the unplaced rows as prior candidates.
Register only one set. The placed set matches all 3,045 bytes without a mask.
The extra 97 equal bytes come from binding the 26 compiler fields and do
not increase the covered extent.

Runtime logs: [traces.json](traces.json) includes each synthetic input,
the common projection checked separately for all three paths, raw sample
records, copies and releases, and per-path controls. The executed program
is an independently compiled Rust fixture with the system allocator.

### Scope and earlier work

The catalogue seed list was empty. The prior #3915 a/b packets test
diagnostics and fee selection. The pair-a/b packets concern HIP-3 admission
and lifecycle unwind records. RE-010 perpetual fill-margin, fill-priority,
resting-priority and RE-004 fill-side-events establish related behavioral
and layout observations. During this work
[RE-006-i3915-makers](../RE-006-i3915-makers/README.md) arrived in
`ef5ffa40241e14c19befcf8ce8341621b1c19689`. It covers behavior on the
timed paths and reports two near misses. Its broader behavioral coverage
is not counted again here. The new comparison closes those residuals and
adds the central builder. The intervening large-engine, level and tracker
registrations concern other intervals. A direct recheck at
`ad57256cb8bdb283786f717dc0d89eaaab1ae9a2` found no overlap for these
six intervals among 131,364 node rows in the index and its live shards,
including unequal extents. An isolated tools.byte_progress.load_coverage
check accepted all three candidate rows with the packet's records and
body hashes. Later registration should count each builder once.

### Boundaries and comparison

All addresses are ELF virtual addresses. Ends are exclusive. The verifier
cross-checks the actual FDE extent against the header entry, decodes from
each caller start, checks direct calls, and requires every internal branch
to land on a decoded instruction. These are selected xrefs.

| Engine call → step | Calls to side 0 and side 1 | Builder and end | Raw equal | Equal outside RELA | Placed equal |
|---|---|---|---|---|---|
| 0x5902f5b → 0x5911dd0 | 0x591241b, 0x5912435 | 0x50bdcd0..0x50be0e8 | 1014/1048 | 1012/1012 | 1048/1048 |
| 0x590acbb → 0x5912740 | 0x5912d8b, 0x5912da5 | 0x50be0f0..0x50be508 | 1014/1048 | 1012/1012 | 1048/1048 |
| 0x23ecf75 → 0x23f5460 | 0x23f5aa2, 0x23f5ac1 | 0x22efec0..0x22f0275 | 920/949 | 917/917 | 949/949 |

Before placement, zero of the three complete STT_FUNC windows are raw equal, three are
relocation-qualified and zero are unmatched. Raw equality is 2,948/3,045.
Only the 26 four-byte fields in the actual RELA sections are excluded
in the middle comparison. Seven bytes in those fields already agree.
Placement resolves all 104 bytes with no residual mask.

### What removed the mismatch

[construct.rs](construct.rs) constructs a participant by side. For a maker, it clones the resting terms without
a second priority charge. For a taker, a present bid maps to a successful
charge or a present zero on error. The old outer binding in
[before.inc](before.inc) holds an error across the common continuation.
Compiled in this probe, that variant reproduces both old 1,048-byte symbol
hashes from the makers packet, SHA-256
`3337afd58015728355332035cb9d655ba5727cbf735412d715393ca874dc0b0a`.
Before placement it matches 978 bytes per copy. After placement it matches
1,012. The priority result occupies rsp+0x90 and its error moves to
rsp+0x100. Directly dropping the error inside the match arm and returning
the value of the match swaps the stack slots. The target at 0x50bddb4
compares the tag at rsp+0x100 and 0x50bdf03 passes rsp+0x90 for disposal.
All nine relocation tuples per body stay fixed. The original
source spelling remains unknown.

[side.rs](side.rs) uses the Builder and BuilderShare field order from
`src/action-wire/src/user/orders.rs`, the participant semantics from
`src/exchange/src/perp_fill_margin.rs` and `perp_fill_priority.rs`, and
the MIT allocator call model from RE-006-node115-orderbook-fde-rebuild.
The unresolved helper signatures, opaque spans, state niche, error envelope
and names are layout inferences. The two timed instances are built in the
PIE rlib with 16 codegen units. [main.rs](main.rs) instantiates the same
function for the central owner in the ThinLTO driver. Each call to the
charge wrapper resolves through its own compiler symbol. The central copy
has a different clone expansion with one allocation error call instead of
two. The driver ignores unresolved externs at link and is never executed.
Only saved post-LTO objects are compared. No external Rust crates or Cargo
graph are needed.

An early single-unit probe emitted 831 bytes and omitted the timed clone
size checks. Explicit slice copies did not reproduce both timed bodies.
Using the ordinary derived clone across codegen units retained those checks.
As a separate negative experiment, applying the immediate drop alone to
a scratch copy of the intervening makers staticlib with its original flags
(including LLVM inline threshold 120) produced **938** bytes per participant.
It does not justify a patch to that packet. The controlled comparison here
uses the same small harness, flags and call boundaries on both sides of
the error-lifetime change.

### Operand placement

For each field the verifier computes destination + addend − field VA,
requires a zero placeholder and addend −4, and checks the complete call.
For GOTPCREL the destination is the unique GOT slot from .rela.dyn for
the selected helper or import. RELATIVE addends 0x44895f0 (position),
0x6355830 (prefixed malloc) and 0x141e264 (allocation error) identify
slots 0x64e4e80, 0x64df480 and 0x64df498. The memcpy GLOB_DAT import
selects 0x64df508. These helper attributions use the position-queries,
jemalloc-source-link and reserve-growth work items.

PLT32 destinations are obtained from other callers. The resting lookups
at 0x556c9f8, 0x556c538 and 0x2c2e18b select priority callees 0x57ccb40,
0x57ccf00 and 0x2bc0050. The call at 0x55cd4ca selects 0x50f0280 for
timed error disposal. The adjacent builder at 0x22efa60 calls 0x2308120
at 0x22efcb9 for the central layout. Thus the same modeled disposal ABI
has different bindings in the two compilation contexts. The verifier
uses no operand from a measured constructor as a placement input. This
assumes the observed node layout and the selected external attributions.
It does not establish helper-body identity, a single linked executable,
allocator behavior, all ABI details, padding, exception metadata, vtables,
or whole-ELF identity.

### Differential checks and limits

[replay.py](replay.py) uses `tools/x86_115.py` from each maker entry through
return or the product failure call. [fixtures.rs](fixtures.rs) drives the
same Rust construction with synthetic callbacks. Each path agrees on
126 projections. The matrix covers both sides, absent, empty, one and
three shares, absent bid, supplied successful bid and actual missing-token
return, all four margin flag combinations, and ordinary or clipped lots.
The last six cases check i64::MAX−1, i64::MAX and unsigned multiplication
overflow in both orientations. Early development treated the second
margin bit as bit 1. The 0x100 fixture exposed that mistake and the
corrected Rust projection uses bits 0 and 8.

Each projection lists the bid and ask records, outcome, error drop count
and ordered side/size releases. A record lists user, signed position, order
ID, optional metadata, priority, client ID, then optional builder address,
fee, capacity, length and the user and amount of each share. A dash denotes
absence. Input capacity six is deliberately distinct from live length.
Each target path makes 156 nonempty clones, releases 116 on failed paths,
and retains 40 at successful return. Timed rejections and product failures
follow 0x5b118c0. Central releases are inline. Before the product failure
call both nonempty buffers have been released. The Rust fixture predicts
the release obligations from ownership and capacity. The interpreter
observes the actual sized release arguments. Accepted result disposal
after return is outside this comparison.

Position, reserved-user classification, fees, capacity, successful charge,
margin, diagnostic disposal, allocation and memcpy are controlled boundaries.
For missing-token cases the actual priority functions return 0x10a. The
40 errors per path yield present zero. No price conversion, settlement,
real unwind, node execution or complete state comparison is claimed.
Observed constructor instructions are 228/234, 228/234 and 191/194.
Static comparison includes the entire functions. Negative checks reject
one bit flip at every source byte, 26 changed addends, 18 shifted bindings,
six altered extents and six interpreted mutations per path. The last group
changes side selection, charge success, both clone strides, release size
and the notional bound in interpreter memory only.

The 2,415-byte parent steps remain unmatched. The makers packet reports
2,305-byte candidates and 956-byte priority candidates against 957-byte
targets. Next isolate pair movement and destruction around 0x591243a and
0x5912daa using the now verified constructor outputs. Orderbook identity
and the broader acceptance gates remain unchanged.
