# RE-010 · Resting perpetual risk and open-order margin

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

What do the two sizes from [match entry](../RE-010-node115-exchange-perp-match-entry/)
control? Calls at 0x23ee00b, 0x5903d7b and 0x590badb all resolve through
0x64e5ad8 to 0x44875a0.

## Decision and writes

1. The descriptor holds effective lots, requested lots and limit at +0,
   +8 and +16, then the user, side and reduce-only flag. 0x4487623
   calls 0x447fe90 with the user, asset, side, limit, kind 1, reduce
   flag, effective lots, zero XMM0 and zero stack option. It receives
   two size limits in RAX and RDX. This packet supplies that pair.
2. 0x4487679 reads oracle row +32. A limit covers the request if the
   order is reduce-only and the limit covers the effective lots, or
   if oracle times limit covers price times effective lots. Both
   products in the latter test must be strictly below signed maximum.
   Coverage by the first limit continues. Coverage only by the second
   returns bit 63 plus 4. Neither returns bit 63 plus 3. These failures
   write no margin. In the complete rejecting operations they consume
   the second ID and give event statuses 20 and 19 respectively.
3. On success 0x44876b7 resolves the clearinghouse account, then
   0x35be560 or 0x455cb20 finds the position. The input leverage and
   signed position come from +4 and +16 of the value. A miss uses
   0x420adb0, zero size and the first tier capped at 20 or 3 on empty.
4. 0x4487834 calls 0x4483bb0 on clearinghouse +0xa8. This is the
   [leverage index](../RE-007-node115-leverage-aggregate-source/).
   The descriptor uses the **requested** quantity even when clamped.
   Lookup or creation precedes the signed price product. On overflow
   0x4483f86 exits with the newly initialized row still present. The
   caller returns success, bit 63 plus 27. Otherwise the chosen side's
   value and quantity increase with signed saturation, then oracle,
   position and leverage are overwritten.
5. 0x4483e69 and 0x4484022 compute old and new exposures. Positive size
   selects the bid value as a floor, nonpositive selects the ask. The
   opposite side can raise that floor. Deduct twice the absolute
   position from its quantity and twice the position notional from its
   value. Cap the remaining value at the integer average times remaining
   quantity. Failed bounds checks leave the floor. Divide by leverage.
   0x44840f8 adds the new margin to the user's unsigned aggregate before
   0x4484101 subtracts the old. Each step saturates independently.
   This ordering matters when the aggregate is already near maximum.

## Reproduction

`src/exchange/src/perp_rest_risk.rs` updates the same margin rows used
by leverage changes. `perp_match_entry.rs` and `perp_order_ids.rs` pass
the entry through the risk decision, preserving early and late error
IDs. `Exchange::stage_perp_limit` accepts a limit provider and skips
reservation on crossing. The existing account wrapper still hands off
before this step. `tests/trading.rs` checks both error tags, debit size,
crossing bypass and saturating order.

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-rest-risk/verify.py`
with Rust 1.95.0 and cached dependencies. The static interpreter replays
the decision, real address and asset hash probes, tree and ring position
lookups, new user and asset creation and the aggregate writes. Preallocated
user map capacity is sufficient. Allocator, memset and the log sink are
modeled. A new user initially stopped on unsupported FS prefix 0x64 at
0x4483ccd. Two guarded local transitions model initialized thread-local
hash seeds 123 and 987. They skip the seed initialization and increment,
which have no further consumer in the single-insertion fixtures.
The preliminary reachability assertion included 0x43bc2f0, but the
observed allocation path uses 0x43bd550. No coverage of the former.

All 2,996 decision and ledger records agree, including 2,063 admissions,
346 reason-4 and 587 reason-3 failures. The logger received 187 value,
137 quantity and 360 aggregate diagnostics. The 192 caller comparisons
also agree, including saturation. All 18 instruction mutations alter
results. `records.json` includes the edges, hashes and controls. Raw
comparisons regenerate in `work/exchange115/perp-rest-risk/`.

The limit pair remains an input. Success through book insertion, fills,
fees, additional ledger writes, malformed rows, zero-leverage traps,
deletion and resizing are outside this result. No milestone changes.
