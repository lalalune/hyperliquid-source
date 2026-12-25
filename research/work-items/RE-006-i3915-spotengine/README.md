# RE-006 #3915 · Spot order insertion in both exchange layouts

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting source `7f21f18d2f99514a8d8d5c84635931ecb883bada`.

## Result

[engine.rs](engine.rs) implements both spot matching engines in Rust.
An offline comparison replaces only the matching function during a
whole placement call. The #115 helpers, the callers and the synthetic
book run in the same interpreter on both sides. Each layout agrees
across 86 scenarios, 355 operations, 300 matching calls, 94 fills,
1,607 journal events, 3,477 allocator operations and 1,968 sets of
helper arguments. The two layouts also agree with each other. There
is no byte registration or full-scope gate change.

All addresses below are ELF virtual addresses. Exact FDEs, LSDA
pointers, full body hashes, call sites, indirect slots, conditional
jumps and the per-scenario comparisons are in [report.json](report.json).

| Layout | Placement | Call site | Matching function, exclusive end |
| --- | --- | --- | --- |
| compact | 0x58fe4d0 | 0x58feaec | 0x5905cf0..0x5909b21 |
| wide | 0x58fabd0 | 0x58fb1ec | 0x590da50..0x5911881 |

Each matching function decodes to 2,874 instructions in 15,921 bytes.
Of 189 calls, seven use registers. The other sites resolve through
direct displacements or RIP-relative slots. The checker validates
their destination set, including cleanup-only targets, and records
register calls separately. Seven helper roles differ between layouts.
The wide exchange skips 0xb70 bytes at +0x7c0. A read guard and final
poison check cover the entire gap. Each replay reaches 1,885 distinct
instructions, 219 observed branch edges and 53 direct helper roles
across its regular cases. These are measured subsets.

## Observed data flow and inferred names

The ABI uses RDI for the result, RSI for the book, RDX for a 0xe0-byte
owned request, ECX/R8D for optional priority, R9 for exchange state and
a stack argument for the journal. The request contains a core through
+0xb7, optional existing order ID at +0xb8, owner at +0xc8 and time in
force at +0xdc. Field names, the Rust types and the division into
methods are inferred. The storage types preserve the observed layout
without reading withdrawn enum payloads as Rust values.

* Admission clones the core including owned buffers. A quote flag
  rejects with 23. Side 0 crosses a best ask at or below its limit.
  Side 1 crosses a best bid at or above it. Time in force 0 rejects a
  cross with 6 and displayed prices. Values 1, 3 and 4 reject a miss
  with 8. Value 2 permits resting. Priority is accepted for 1 or for
  0 with the exchange switch at +0xa70. The latter rejects reduce-only
  with 26. Other disallowed priorities return 25. Remaining reduce-only
  requests observe balances then return 5. The size assertion, price
  ceiling of 10^15, tick test, pair status and minimum check follow.
  The order counter at +0x38 saturates at u64::MAX. A preset ID skips
  that increment, and even a resting preset returns a zero new-rest flag.
* Levels iterate by crossing price, then the linked maker slots provide
  within-level order. At 50,000, the time-priority case removes 20,000
  lots from order 100 then 10,000 from order 101. With the switch set,
  priority 30 then 5 then an ordinary order gives IDs 101, 102, 100.
  The 24-level case consumes 22 entire bids from 50,230 through 50,020
  and 16,000 at 50,010. Price, hold and capacity failures after a fill
  can suppress a rest while retaining that fill.
* Equal owners or two users accepted by 0x421a520 give disposition 2
  and cancellation code 9. A reduce-only maker gives disposition 1
  and code 10. Both defer the maker ID under its owner. The spot
  sweep initializes its optional affected-user set as absent at
  0x5906893 in the compact copy. The conditional follow-up traversals
  remain in source. No regular case enters the reduce filter.
* Fee requests at 0x3c11de0 use 10^9, maker before taker. A spendable
  cap below the proposed quantity records reason 18. A positive cap
  still permits a fill. The base and quote controls fill 12,345 and
  12,200 lots respectively. The participant pair is bid then ask,
  0x128 bytes each. The price-times-quantity check rejects a u64
  overflow or a value above 2^63−2. The step then computes payment,
  adds a hold, settles at 0x3c0c8b0 and resizes the maker at 0x5192240.
  In the synthetic short-total case the book still fills, settlement
  fields remain absent and the taker's 20,000,000,000 hold remains.
  Quantity underflow and overflow arms log and saturate in the observed
  instructions. Those log arms were not reached during ordinary replay.
* The 0xb8-byte sweep accumulates 32-byte removal entries, 648-byte
  fills, 40-byte cancellations and per-owner ID vectors. A rest moves
  the original buffers into a 0x110-byte slot and registers the ID,
  optional client ID, user slot and open count. A non-resting close
  generates a description except for kind 9. In the 712-byte journal,
  fill rows under tags 6 and 8 exchange the price and pair fields
  relative to the engine result. The replay also checks change rows,
  description fields, builder rows, child descriptions, deferred IDs
  and the order of tags 2, 3, 6, 8 and 10.

## Comparison and controls

The MIT implementation shares book routines and ABI work with the
perpetual insertion reconstruction RE-006-i3915-perploop. The verifier
uses the existing [whole-call interpreter](../RE-006-node115-whole-match-call/)
and [spot fixtures](../RE-010-node115-spot-whole-call/). It adds
[51 scenarios](extra.py) to the existing 35. They include deliberately
altered records. Preset IDs, kind 9, children and builder rows are
injected at the engine boundary. Corrupt level heads, out-of-bounds
and vacant slots and oversized maker quantities are synthetic tests,
with no inference about public request reachability.

The replacement is separately linked at 0x8000000. The checker asserts
that the replacement enters at the real caller's edge and never visits
the original matching code. It compares the engine response and event
rows at return, the wrapper's response and events, helper inputs,
the resulting book, balances, overflow records, allocations including
addresses, sized frees and the live allocator map. It compares helper
order apart from memcpy, free and drop_core because those calls can
inline. Both original traces remain in [observations.json](observations.json),
along with inputs and the common outputs. Its SHA-256 is
`dd0fabf250e8bab2374e57805261ab8fcffabdc76dbc2fc2e1268267730e7a16`.
Only active fields are projected. Inactive storage, padding, arbitrary
pointer identities and every possible heap write are outside that
comparison. The interpreter supplies deterministic allocation, seed,
memory primitives and overflow logging. No captured process ran.

An initial version constructed an empty present user set, producing an
extra cleanup call. A second discrepancy involved the spare core clone
when a partial fill rested. Releasing it before the two scratch queues
changed the allocator sequence even when the visible book agreed.
The implementation now releases that clone last. A malformed builder
fixture also wrote past its 20-byte address and was corrected before
recording the comparison.

Per layout, 26 independent target branch inversions and ten separately
recompiled Rust changes are detected. Of these, the target notional
and source notional changes halt the interpreter, and the inverted
capacity branch fails lookup. The others produce observation changes.
Six normal test scenarios compare panic routine and location and stop
at the call. No unwind, out-of-memory or panic cleanup equivalence is
claimed. Static branches such as the failed hold path and dormant
user reconciliation need additional independent cases. The helper
bodies remain separate reconstruction obligations.

## Reproduction

Use Linux x86-64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
GNU ld 2.42 and rustc 1.95.0 with LLVM 22.1.2. From the repository root

    p=research/work-items/RE-006-i3915-spotengine
    mkdir -p work/spotloop
    rustfmt +1.95.0 --edition 2021 --check "$p/engine.rs"
    python3 -B -u "$p/compare.py" > work/spotloop/spotengine.log
    diff -u "$p/check.log" work/spotloop/spotengine.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The verifier invokes rustc directly, edition 2021, no_std library,
opt-level 3, panic=unwind, one codegen unit, with --cfg wide only for
the second layout. There are no Cargo dependencies. Two clean builds
per layout agree in object and linked hashes, all 211 relocations and
all 87 bindings, using ld --no-relax and explicit --defsym addresses.
The *.o.bin files retain raw STT_FUNC bytes. The other *.bin files
retain the linked functions. Initial recording uses --write. Each
source body is 12,439 bytes. At equal offsets 904 bytes agree raw and
798 after separate placement. No masks are applied. This is a negative
full-body byte comparison. The next question is whether independent
Rust can replace the two participant constructors under the same
tests, including both outcomes of priority conversion.
