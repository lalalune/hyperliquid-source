# RE-005: the ledger event after a finalized-withdrawal decision (0x2c02dd0)

- Component ID: bridge, withdrawals (#3917). The VoteEthFinalizedWithdrawal
  action body `0x2c02dd0` that wraps the Bridge2 state step `0x44d7b10`.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: repository base
  `9243cbff1` (see `offline.log`). There is no upstream source. The Rust is
  independently authored.
- Claim status: decoded instructions, FDE extents, relocations, jump-table
  entries, strings, constants, the Location and the def-use result are
  observations. The names `LedgerDelta`, `withdraw`, `usdc`, `nonce`, `fee`,
  `bridge2_withdraw_fee`, `Clearinghouse` and "perp DEX 0" are tied to the
  offsets by the binary evidence below. The type identities across functions
  and the role of the two instantiations are inference.
- Scope included and excluded: included is all of `0x2c02dd0`
  (138 instructions, pinned whole), the arm-47 argument setup in the switch
  `0x2bdbaa0`, the duplicate `0x54f2b10`, the event lanes of the second
  instantiation `0x54f2840`, and both sinks. Also included are the sink
  entries and option test of `0x51fb310`, the release arm of the error value
  (`0x44e0810`), the Display texts of 0x154 and 0x156, and the serializer arm
  that names the delta. Excluded are the internals of `0x44d7b10` (sibling
  packets), of the recorder `0x51ca4e0` and of slot `0x64e0990`
  (`0x1629690`), the other 23 delta variants, and allocation failure. Also
  excluded are unwinding, the meaning of Exchange +0xb9b, and which runtime
  mode reaches `0x54f2840`.

## What was open and what this packet closes

`finalized-vote-decision` stopped at the question of what ledger event
`0x2c02dd0` emits through slot `0x64e6ad0` after a decision. The tag-0x156
value that is passed to `0x44e0810` just before the event is built is not
part of the event. 0x156 is an eagerly built `Err` value ("Invalid perp DEX")
from the perp DEX 0 lookup, and `0x44e0810` is its drop glue. The event
itself is the `LedgerDelta` variant `withdraw`. In this instantiation its
sink is `0x3fbb2a0`, which only releases the update.

Related packets:
- `RE-010-node115-dispatch-switches` (`arms.tsv`) maps arm 47 of the direct
  switch, `vote_eth_finalized_withdrawal`, to the call at `0x2bdbd73`.
- `RE-001-node115-loc-edge-2c03037` decoded the Location edge at
  `0x2c03037`.
- `RE-010-node115-sub-account-handlers` reached `0x3fbb3a4` through table
  entry 14 and called the event context "discarded".
- `RE-005-node115-event-context-id` excluded the helper behind `0x64e6ad0`.
- `RE-007-node115-dex-registry-logic-byte-matches` mapped Exchange +0x7c8
  lookups with the same Location.

This packet uses those results as cross-checks and re-derives every byte it
relies on.

## Evidence (observations)

Arguments of `0x2c02dd0`, as arm 47 of the direct switch `0x2bdbaa0` passes
them (`0x2bdbd46`..`0x2bdbd73`):
- RDI is the 112-byte result.
- RSI is passed through, and `0x2c02dd0` uses it as the Exchange.
- RDX points to a 20-byte copy of `[r13]` (`0x2bdbd4a`..`0x2bdbd65`).
- RCX is the payload at `r12 + 8`.

This function reads the payload at +0x20 (nonce), +0x28 (usd) and
+0x30..+0x44 (user). The rest of the 88-byte layout, value +0x00..+0x20 and
destination +0x44, comes from the sibling `state.rs` model.

1. `usd >= 0x0ccccccccccccccc` stores word 0x154 and the usd at +8 without
   calling anything (`0x2c02de6`..`0x2c02df7`, `0x2c02f9e`, `0x2c02fa3`).
   Display arm `0x46f08fd` prints "Invalid input number" (`0x7ddd36`, 20).
2. The state step is called through slot `0x64e7a68` (RELATIVE `0x44d7b10`)
   with RSI = Exchange +0xba0, RCX = the RDX argument, R8 = Exchange +0x3f08
   and R9 = a copy of the 12 bytes at Exchange +0x60/+0x68
   (`0x2c02dfd`..`0x2c02e38`).
3. A result word other than 0x1a2 is forwarded with all 112 bytes
   (`0x2c02e5c`, `0x2c02e62`, `0x2c02fa9`..`0x2c02ff9`).
4. Byte +2 is compared with 1 only (`0x2c02e68`). Any other value stores the
   word 0x1a2 and returns (`0x2c02f97`). Success never writes more than the
   word.
5. With byte +2 equal to 1, `[Exchange+0x7d0] == 0` reaches
   `unwrap_failed`-shaped slot `0x64df6a0`. It receives message `0x7d3212`
   ("called `Result::unwrap()` on an `Err` value", 43), the value 0x156,
   vtable `0x648c5f8` and Location `0x648b990`
   (`l1/src/dex_registry/clearinghouses.rs:11:29`), at
   `0x2c02e70`/`0x2c03022`..`0x2c0304e`. The vtable is drop `0x44e0810`,
   size 0x70, align 0x10, fmt `0x46ef6d0`. That fmt formats through
   `0x46dd810` and slot `0x64e28a0` = Display `0x46ef710`. The arm for 0x156
   prints "Invalid perp DEX" (`0x4558a0`, 16). Otherwise the same 0x156 value
   is built and passed to `0x44e0810` (`0x2c02e9e`, `0x2c02eaa`). In
   `0x44e0810`, 0x156 takes `0x44e085a` to the bare return at `0x44e09ca`.
   `0x2a8b2e0` uses the same shape with index `asset / 10000`, stride 0x510,
   base Exchange +0x7c8 and the same Location.
6. The delta is built at frame +0x100 (`0x2c02e7e`..`0x2c02f05`):
   - +0x00: `0x8000000000000000`.
   - +0x08: `cvtsi2sd(usd) / [0x4599a0]`, which is f64 1e6.
   - +0x10: the nonce.
   - +0x18: `[[Exchange+0x7c8] + 0x4c0]`, converted by the unsigned u64
     sequence (`0x451210` = 0x43300000, 0x45300000; `0x450170` = 2^52, 2^84;
     one `addsd`), then divided by 1e6.
7. The users vector is one 20-byte allocation (slot `0x64df480`, size 0x14,
   failure slot `0x64df490` with align 1) holding input +0x30..+0x44. It has
   capacity 1 and length 1 (`0x2c02f0d`..`0x2c02f49`). The time is read again
   from Exchange +0x60 after the step (`0x2c02f52`). memcpy moves 0xb0 delta
   bytes (`0x2c02f6e`).
8. Slot `0x64e6ad0` (RELATIVE `0x3fbb2a0`) is called at `0x2c02f91` with RDI =
   Exchange +0xb9b, RSI = users, RDX = time, RCX = result +3..+0x23 and R8 =
   delta.

The sink `0x3fbb2a0` (FDE `0x3fbb2a0..0x3fbb420`) computes the niche index
(`0x3fbb2b1`..`0x3fbb2c9`, dataful variant 0x15), dispatches through the
24-entry table `0x7bf998`, releases the fields each variant owns, then
releases `capacity * 20` user bytes. All releases go through slot `0x64df4a0`.
Entry 0 goes straight to `0x3fbb3a4`. A def-use pass over its CFG,
including all 24 table targets, finds these entry registers read before any
write: the callee-saved pushes, the alignment `push rax`, RSI and R8. RDI,
RDX and RCX are never read. No instruction writes memory through an operand.
In this instantiation the event is built and then discarded.

Naming of the delta. Serializer `0x53d2ff0` computes the same niche index and
dispatches through table `0x9237b4`. Entry 0 is `0x53d3028`, which writes
`"type": "withdraw"` (`0x45a144`, `0x4591a0`), `"usdc"` from +0x08 and
`"nonce"` from +0x10 (`0x459f5c`, `0x9245b5`). It then jumps to a tail that
writes `"fee"` from +0x18 (`0x925291`). The two float lanes use entry
`0x507efc0` and the nonce uses `0x5079ee0`. "LedgerDelta" (`0x925286`)
starts the name pool used by this serializer.

Naming of the fee. The 19-field serializer `0x4481b40` writes
`adl_shortfall_remaining` from +0x4b8 and `bridge2_withdraw_fee` from +0x4c0
(`0x4481f1e`..`0x4481f57`). Its caller `0x419e240` walks 0x510-byte elements.
The pool holds "struct Clearinghouse with 19 elements" (`0x5cad64`), and
`0x2a8b2e0` indexes Exchange +0x7c8 with the same stride.

Second instantiation. `0x54f2840` has the same structure with Bridge2 at
+0x1710, history at +0x4a78, clearinghouses at +0x1338/+0x1340 and sink self
at +0x7c0. It writes the same four delta lanes (`0x54f295f`..`0x54f2983`) and
calls slot `0x64ebc18` = `0x51fb310`. That sink tests `[self+0x798]`
(`0x51fb367`..`0x51fb370`). When that word is not 2^63, it copies the time,
the 32-byte hash, the delta and the users (0xc8 bytes) and calls
`0x51ca4e0`. Otherwise it releases them (`0x51fb394`). `0x54f2b10` is
instruction-for-instruction equal to `0x2c02dd0` after RIP and branch targets
are resolved. The only difference is the unwind cleanup callee at `0x2c03076`
(`0x2c97170`) and at `0x54f2db6` (`0x5631820`).

Census over `.text` (E8 rel32 calls and FF 15 slot calls):

| Target | Sites |
|---|---|
| `0x2c02dd0` | `0x2bdbd73`, `0x2c08451` |
| `0x54f2b10` | `0x551fb28`, `0x55f9c6f` |
| `0x54f2840` | `0x551c978`, `0x55fad3f` |
| slot `0x64e7a68` (`0x44d7b10`) | `0x2c02e38`, `0x54f28a2`, `0x54f2b78` |
| slot `0x64e6ad0` (`0x3fbb2a0`) | 52 calls: 26 below 0x3000000, 26 at or above 0x5000000 |
| slot `0x64ebc18` (`0x51fb310`) | 26 calls, all at or above 0x5000000 |

No FF 25 jump uses these slots.

## Inferences

- In `0x2c02dd0` the 0x154 gate makes the identical gate inside `0x44d7b10`
  unreachable for this caller.
- The ledger hash is the decided value. With the sibling model,
  `WithdrawalHandoff::finish` copies it to result +3..+0x23, so it equals
  input bytes 0..32 on a decision.
- The 26/26/26 split suggests three copies of the same 26 ledger emission
  sites. Two copies discard, and one records when its option is present.
  Which runtime mode selects the recording copy was not traced.
- `cvtsi2sd` is exact for the usd because the gate bounds it below 2^63, so
  `usd as f64` is the same value.

## Reproduce

From the repository root. This needs Python 3 with Capstone 5.0.7 and numpy
(the run used 2.3.5), and Rust 1.95.0. Nothing is executed or emulated.

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-ledger-event/verify.py
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml -- --test-threads=1
cargo test --offline --locked --release --manifest-path src/bridge/Cargo.toml -- --test-threads=1
python3 research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-ledger-event/rust_mutants.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-ledger-event && sha256sum -c MANIFEST.sha256)
~~~

`verify.py` checks the target size and digest. It derives 14 FDE ranges from
`.eh_frame_hdr`/`.eh_frame` and sweeps each one linearly to its exact end. It
requires the following:

- 184 anchors with exact Capstone text and 33 RIP targets
- the full 138-instruction listing of `0x2c02dd0`
- the single-difference comparison with `0x54f2b10`
- the def-use result for `0x3fbb2a0`
- 11 relocation slots, 15 data items, 4 jump-table entries, the Location and
  the vtable
- the census
- the 7 Rust constants of `src/bridge/src/finalized_withdrawal.rs`

Its byte-exact record must equal `records.json`. It must reject 21
single-byte patches, a truncated target and a dropped anchor. Pass `--write`
to regenerate `records.json`.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS. Both cargo profiles pass, including 8 new
  tests in `src/bridge/tests/finalized_withdrawal.rs`. 13/13 Rust mutants are
  killed. See `offline.log`.
- Proof of change: adds `src/bridge/src/finalized_withdrawal.rs`
  (`vote_eth_finalized_withdrawal`, `LedgerDelta::Withdraw`, `LedgerSink`,
  `DiscardLedger`, `ExchangeView`) and its tests, plus one `pub mod` line.
- Runtime logs: static analysis and offline Rust tests only. No captured
  execution, networking, keys or datasets.

## Implementation and comparison

`vote_eth_finalized_withdrawal` takes the 88-byte input, an `ExchangeView`
(the `bridge2_withdraw_fee` of each perp DEX and the 12-byte time), a closure
for the state step and a `LedgerSink`. It follows steps 1 to 8 in native order
and reuses `WithdrawalEntryError` for the 0x154 and forwarded shapes.
`DiscardLedger` mirrors `0x3fbb2a0`. The panic text equals the 43-byte
message, ": " and the Display text. The tests cover these cases:

- the native lanes with a result hash that differs from the input, and only
  perp DEX 0 read
- the gate at the bound, before any state step
- whole forwarding of six error words, including 0x00a2
- flag values 0, 2, 0x81 and 0xff, which do not read the perp DEX
- the unwrap panic text
- f64 bit patterns computed independently in Python (`5/1e6` against
  `5*1e-6`, fees at 2^63+1 and u64::MAX, and round-to-even at 2^53+3)
- a composition with `lookup_fresh_withdrawal` and `vote_and_finish` in which
  only the third of four equal-stake votes records, and the fourth forwards
  the 0x94 image

No compiled comparison with the native function was made.

## Results and limitations

The metrics are 14/14 FDE ranges, 184/184 anchors, 138/138 listing
instructions, 1 expected duplicate difference, 11/11 slots, 15/15 data
items, 4/4 table entries, 7/7 Rust constants, 21/21 byte controls and 13/13
Rust mutants. These are static witnesses and model tests, not runtime
equivalence. Still unresolved:

- the recorder `0x51ca4e0`, slot `0x64e0990` (called at `0x51fb3ae`) and the
  byte at `self+0xb68` (read at `0x51fb39e`)
- what selects the `0x54f2840` instantiation
- the other delta variants
- where the 20 bytes at `[r13]` in the switch come from
- allocation failure and unwind paths

No progress gate is requested. Next question: what does `0x51ca4e0` store
for a recorded `LedgerUpdate`, and which caller of `0x551c978`/`0x55fad3f`
selects the recording instantiation?
