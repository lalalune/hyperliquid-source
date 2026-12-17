RE-008 node 115 consensus: async move block future drop glue 0x5a5c2e0 (relocation-qualified, 261 B)
=====================================================================================================

Lane: consensus approach B (issue 3926). One complete .text FDE, 0x5a5c2e0..0x5a5c3e5, newly
registered as `node115-fp-re008-async-block-future-drop-5a5c2e0` in research/byte-windows.json.
No registered window (inline or in any research/byte-windows/*.json shard) overlapped this extent
before registration (overlaps.py output in offline.log is empty). No other window is claimed.

Result
------

src/main.rs (rustc 1.95.0 stable, lto=thin, overflow-checks, default codegen-units=16, tokio
1.53.1, tikv-jemallocator 0.6.0, upstream path crate up/) rebuilds the drop glue of the future
returned by `outer`, an `async move` block, at the exact target extent:

| target | extent | bytes | non-relocation equal | relocation bytes |
|---|---|---|---|---|
| 0x5a5c2e0 | 0x5a5c2e0..0x5a5c3e5 | 261 | 201/201 | 60 (15 fields) |

Relocation fields (records.json): the inner awaitee drop (target direct call 0x5a59800), the
four-Arc value drop (target 0x5a4e6a0, the RE-008-node115-consensus-four-arc-drop-bytes window),
the Sender pair drop (target 0x5a56e20, the RE-008-node115-consensus-sender-arc-drop-bytes window,
also as the final tail jmp), Arc::drop_slow through GOT slot 0x64e7208, _Unwind_Resume (0x63f0a50)
and panic_in_cleanup (slot 0x64df4c0). Every source relocation lands on the target function that
the matching rebuilt symbol names. The FDE has an LSDA; the LSDA bytes are not compared.

Controls: codegen-units=4 also matches; codegen-units=1 gives 512 B and does not match; the
async fn form (feature asyncfn) gives 266 B and does not match.

Observations (static reads of artifacts/node/115/hl-node only)
-------------------------------------------------------------

* A state byte at +0x188: 0 drops the value at +0 (call 0x5a4e6a0), the Arc at +0x38 and the pair
  at +0x40 (tail jmp 0x5a56e20); 3 first drops the awaitee at +0x90 (call 0x5a59800) and then the
  same three fields; other states return.
* The Arc at +0x38 uses GOT slot 0x64e7208, the same slot the four-Arc drop 0x5a4e6a0 uses for its
  field at +0x18 (offline.log relocation listing), so both hold an Arc of the same type.
* Eight direct call sites in five FDEs; FDE 0x5a7b2c0 references consensus/server.rs (142, 405,
  481). The other four FDEs reference no consensus Location records.

Inferences
----------

* The value is a coroutine whose captured variables stay in the prefix in both the unresumed and
  the suspended state, as for an `async move` block; the same body written as an `async fn`
  (control feature asyncfn) moves its arguments into saved locals and gives 266 B, no match.
  Captures, in prefix order: the four-Arc value, 24
  bytes without drop glue, an Arc, the (Sender, Arc) pair; 0x40 bytes of saved locals without drop
  glue precede the 0xf8-byte awaitee.
* The three NonNull words, the [u64; 8] local and the inner future body are placeholders that
  reproduce those sizes; they are not claims about the node types.

Unknowns
--------

* The real captured types, the awaited future (0x5a59800, 566 B, not analysed) and the code at
  server.rs that builds this future.

Reproduce
---------

    python3 -B research/work-items/RE-008-node115-consensus-async-block-future-drop-bytes/rebuild.py --build
    python3 -B research/work-items/RE-008-node115-consensus-async-block-future-drop-bytes/rebuild.py
    python3 -B research/work-items/RE-008-node115-consensus-async-block-future-drop-bytes/rebuild.py --attribution
    python3 -B -m unittest tests.test_node115_consensus_async_block_future_drop_bytes

--build runs cargo offline and locked (needs tokio 1.53.1 and tikv-jemallocator 0.6.0 in the
local registry); without it the committed rebuilt.hex is recompared against the target. No
captured binary is executed.
