# RE-001 rust-core-p02: drop glue for an enum over TxEnvelope at 0x23013d0

## Result

One window is registered: **0x23013d0..0x230153c, 364 B**, rust-core drop glue
core::ptr::drop_in_place for a two-variant enum whose payloads are an alloy-consensus 2.1.1 TxEnvelope and a
Signed<TxLegacy>. The rebuilt body is equal to #115 outside its 4-byte relocation fields: 282 raw-equal bytes, and
census.py checked every masked field against what #115 encodes there: calls to the registered Signed<TxEip1559>,
Signed<TxEip2930>, Signed<TxEip4844Variant> and TxEip7702 drops, the jump table, the GOT slots of the jemalloc and panic
functions, and the Once panic message and location. The census accepted 1 window and rejected none; see offline.log.

## Observations, from #115

- Tag word at offset 0. Tags 0..=2 and 6 go to the Signed<TxEip4844Variant> drop at offset 0, because TxEip4844Variant
  uses tags 0..=2 as its own niche; 3 drops the Bytes at 0x20 for Legacy; 4 and 5 call drops at +0x10 for Eip2930 and
  Eip1559; 7 and above call the TxEip7702 drop at +0x10 and then check the OnceLock state at 0x138.
- Tag 8 is checked first and drops the same shape as Legacy: Bytes at 0x20 and the OnceLock<B256> state at 0x108,
  with the unreachable "invalid Once state" panic.
- The function has two direct callers in #115, both in one unregistered function: call sites 0x22da5dc and 0x22da77c.

## Inference

The outer type is an enum with two variants, Envelope: TxEnvelope and Legacy: Signed<TxLegacy>. Tag 8 is the
first free niche value after the envelope tags 3..=7. Its name is NOT known: EnvelopeOrLegacyStandIn in
crate/src/main.rs is a stand-in name, and the window label carries it. The function-owners table gives lead,
sysroot:std by the library-location rule; the window is registered as foundation / rust-core drop glue.

## Build devices, not claims about the node

- The d1..d10 functions give the per-variant drops other callers so they stay out of line, as in #115. Without the
  extra TxEip7702 users the TxEip7702 drop is inlined and the outer drop is 516 B.
- With no second TxEnvelope user the envelope drop is inlined into the outer drop, as #115 does. A separate
  TxEnvelope user gives a 141 B outer drop that calls a 442 B envelope drop.
- The jemalloc global allocator is required: without it every Vec drop passes no size, sdallocx is not used, the
  TxEip7702 drop shrinks from 182 B to 147 B and gets inlined.
- Codegen units: 16, as in the other alloy harnesses. A sweep while developing, not logged, gave 364 B for 2, 4 and
  16 units and 194 B for 1.

## Reproduce

From the repository root: bash research/work-items/RE-001-node115-rust-core-p02-envelope-drop/run.sh. It writes offline.log and builds into ./work; delete work afterwards.
The census script is a byte-identical copy of the state-override packet census.py, checked in offline.log.
