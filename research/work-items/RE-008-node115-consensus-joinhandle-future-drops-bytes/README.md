RE-008 node #115 consensus: two async-future drop glues 0x5a49e90 / 0x5a42c50 (relocation-qualified, 62 + 69 B)
==============================================================================================================

Lane: consensus approach B (issue 3926). Two complete .text FDEs, newly registered as
`node115-fp-re008-joinhandle-future-drop-5a49e90` and
`node115-fp-re008-joinhandle-outer-future-drop-5a42c50` in research/byte-windows.json (no overlap
with any existing window was found before registering). No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0, lto=thin, overflow-checks, codegen-units=1, tikv-jemallocator 0.6.0,
tokio 1.53.1) rebuilds both drop glues at the exact target extents:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a49e90 | 0x5a49e90..0x5a49ece | 62 | 58/58 | 4 (GOTPCREL +57) |
| 0x5a42c50 | 0x5a42c50..0x5a42c95 | 69 | 65/65 | 4 (GOTPCREL +36) |

Both GOTPCREL fields relocate to `_rjem_sdallocx` in the rebuild. In #115 they point at GOT slot
0x64df4a0, whose on-disk value is 0 and whose only dynamic relocation is R_X86_64_RELATIVE addend
0x635de30 (`_rjem_sdallocx`, the same slot as RE-008-node115-consensus-qc-error-drop-bytes).
The codegen-units=16 control gives the same relocation-qualified bytes for both, so this unit does
not discriminate the codegen-unit setting. Numbers: offline.log, records.json.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* Each target is one .eh_frame FDE with no LSDA and exactly one direct caller, both inside FDE
  0x5a79730, whose Location records name node/src/consensus/rpc.rs (197, 218, 230) and
  node/src/consensus/server.rs (481) (RE-008-node115-consensus-closure records.json).
* Both calls follow a store of byte 2 through a stack-held pointer (0x5a7b02b, 0x5a7b0aa).
* 0x5a49e90 reads a state byte at +0x40. State 0 frees a byte buffer (capacity +0, pointer +8,
  align 1). State 3 takes the task header pointer at +0x38, tries lock cmpxchg 0xcc -> 0x84 and
  otherwise tail-calls vtable slot +0x20 of the header's vtable (+0x10). Other states return.
* 0x5a42c50 returns unless the byte at +0x58 is 3, then runs the same logic with every offset
  shifted by +0x10 (inner state +0x50, buffer +0x10/+0x18, header +0x48).

Inferences
----------

* The cmpxchg 0xcc -> 0x84 and slow-path vtable slot are tokio's inlined JoinHandle drop
  (drop_join_handle_fast, then drop_join_handle_slow), so 0x5a49e90 is the drop glue of an
  async fn/block future whose unresumed state owns a String/Vec<u8> and whose suspend point 3
  awaits a tokio JoinHandle. 0x5a42c50 is an outer async future whose only suspend point holding
  owned data (state 3) awaits that inner future at +0x10 and whose unresumed state owns nothing
  that needs dropping.
* The rebuild reproduces this with tokio::spawn(async move { .. }).await on the String and four
  words (0x18..0x38), wrapped by an outer async fn of one u64. These identifiers are placeholders.

Unknowns
--------

* The real function names, the contents of +0x18..+0x38 and the outer prefix +0x00..+0x10: drop
  glue does not read them, so they are only constrained to need no drop.
* Whether the JoinHandle comes from spawn, spawn_blocking or another tokio constructor (all give
  the same JoinHandle drop).
* String vs Vec<u8> for the owned buffer (identical bytes).
* Which await in 0x5a79730 (rpc.rs vs server.rs Location) these futures belong to.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-joinhandle-future-drops-bytes/rebuild.py --build
    python3 -B -m unittest tests.test_node115_consensus_joinhandle_future_drops_bytes

--build runs cargo (offline, locked; needs tokio 1.53.1 and tikv-jemallocator 0.6.0 in the cargo
cache) twice under work/; without --build the committed rebuilt.hex is recompared. Nothing captured
is executed.
