# RE-010 · Exchange writes from selected global actions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Which selected votes
change the outcome and end-block fields, related address sets, switches,
numeric limits and clocks? The independent MIT changes are in
`src/exchange/src/{global_actions,global_vote,lib,orchestrator}.rs` and
`src/exchange/tests/global_actions.rs`.

## Boundaries

The [vote selection study](../RE-010-node115-exchange-global-vote/README.md)
stops at 0x2bf0528. This packet follows the actual call from that site into
the FDE 0x28cd7a0..0x28d8ac4. RDI is the return area, RSI the reconstructed
vote and RDX the compact Exchange. At 0x28cd7bd..0x28cd7dd words below
20 use index 77. Other tested words use word minus 20. The signed offsets
at 0x5fc024 are relative to that same base. The caller's copy table at
0x60a558 uses the same indexing. [records.json](records.json) records the
two table entries per tested word, reached bytes, offsets, hashes and
counts. The interior targets are branches of one function.

The short names come from the [global source handoff](../RE-001-node115-global-source-handoff/)
and the action-wire selector. To identify eight fields independently the
verifier checks the owner's displacement, name reference, literal length
and writer destination on #115. See the earlier [direct field](../RE-009-node115-rmp-exchange-direct-leaves/),
[address set](../RE-009-node115-rmp-exchange-address-sets/) and
[miscellaneous field](../RE-008-exchange-misc-offsets-115/) evidence.
0x5481635 passes +0x3908 to 0x5675850. There +0xc0 is aci and +0xf4 is
tde. Other uncertain meanings retain the selector names.

## Observed effects

The success exit at 0x28d5e01 writes 0x1a2. The following byte writes
take the value directly from vote +8.

| Word and selector | Exchange offset | Identified field or use |
| --- | --- | --- |
| 43 y | +0x42ac | spot_disabled |
| 49 E | +0x3e8 | E |
| 73 ee | +0x42ad | evm_enabled |
| 77 ii | +0x37d9 | ii |
| 93 zz | +0xb98 | zz |
| 94 AA | +0x42ae | hip3_no_cross |
| 96 CC | +0x42af | dex_abstraction_enabled |
| 103 KK | +0x2a8 | same flag set at 0x2c269d9 on outcome failure |
| 111 VV | +0x2a9 | adjacent byte, independent of KK |
| 123 jjj | +0x39fc | tde |
| 131 rrr | +0xa72 | rrr |
| 132 sss | +0x37db | selects the wrapper at 0x2c71930 for end-block sends |

Words 45 A, 47 C and 48 D pass an address at vote +9 to 0x243cc80
when byte +8 is true and 0x243f0e0 when false. They insert into or
remove from +0xb78 (the outcome set), +0x41e8 (allowed_liquidators)
and +0x930 respectively. Word 68 Z uses 0x243cfc0 and 0x243e300 on
+0x1098. Duplicates and absent removals succeed. The all-zero address
is accepted here. 0x2c26a37 addresses the first set independently.

For the scalar checks below the exclusive limit is 0x0ccccccccccccccc.
Rejection at that limit returns 0x154 with the value at output +8
unless specified otherwise.

| Word and selector | Exchange offset | Behavior |
| --- | --- | --- |
| 21 b | +0x948 | Checked, additionally rejects zero with 0xa1 |
| 33 o, 79 kk, 108 RR | +0x3f58, +0x780, +0x4270 | Checked, last is pmn |
| 61 Q, 127 nnn | +0xd88, +0x2fc0 | Only check Some. For nnn, 0x28d1450 writes 1 at error +8 |
| 80 mm | +0x4128 | Chain byte 3 returns 0x91 before the limit. Otherwise check limit, then 100 through 300,000 inclusive or 0x151 |
| 65 W | +0x80 and +0x88 | First require token below +0xb8 or return 0xfa with index. Only if still unset, read row from +0xb0 with stride 0x158. Set once for exact four bytes HYPE at row +0x38/+0x40 |
| 66 X | +0x1090 | Check limit first. Write only for present W, after 0x64e0b20 → 0x1560a40 |
| 67 Y | +0x10e4 | Write the byte only for nonzero X and present Q, including Some(0) |
| 70 bb | +0x1030 and +0x1038 | Check limit. Cap seconds at 172,800, multiply by 1,000 and store interval plus floor of 31,536,000,000 divided by it |
| 71 cc | +0x1050 and +0x1058 | Check limit. Require 1 through 172,800 seconds or return 0x153. Use milliseconds and 0x64e6b70 → 0x469b7e0 to reset current bucket from the clock at +0x60 |
| 128 ooo | +0x39c8 | Check limit. Write aci only for divisors of 10,000. Other positive values return 0x155 |

At zero, 0x28cde54 (bb) and 0x28cdf77 (ooo) reach unsigned division
by zero before writing. The interpreter stops at that instruction.
DivisionByZero in Rust and -1 in the comparison are local markers.
The W token feeds the comparisons at 0x2c7187e and 0x2c71888. The
end-block test checks the resulting 20-byte sender and both routes.

## Evidence

Change types — non-UI. Offline commands with cached dependencies follow.
[validation.txt](validation.txt) includes tool versions, digest, source
hashes, actual test output and integration build excerpts.

```sh
N=research/work-items/RE-010-node115-exchange-global-actions
python3 -B "$N/verify.py"
python3 -B "$N/identity.py"
(cd "$N" && sha256sum -c MANIFEST.sha256)
```

14,399 transitions in 423 sequences matched. Of these, 12,652 enter
the dispatcher directly and 1,747 enter vote selection, with 1,660
subsequent calls to the dispatcher. All 29 words traverse both tables.
The tests cover both voter orders, denied and dual-role callers, both
flag values, all 256 chain bytes for mm, full option boundaries, every
integer 0 through 10,001 for ooo, 40-member insertion and shuffled
removal, name length and case, and calendar inputs spanning years
-100 to 262142 including leap seconds. There were nine division stops.
All 27 one-byte mutations changed a projection. The independent vote
suite still matches 2,963 submissions and eight large-tree counts.

The verifier retains raw streams under ignored work/exchange115/applied.
Input columns are reset, chain, mode (direct, dual, validator, listed or
denied), three packed clock words, native tag, value, option payload and
hex address. Output columns are status, detail, success/selected, token
row consulted, remaining round count, all flag and scalar values, three
options, both pairs of period words and four length-prefixed sets in
tree order. Absent payloads and inactive error details project to zero.
The interpreter uses the earlier vote memory, allocation and weight
contracts. It removes the callback stub and checks the actual payload
at application. The already initialized static pair at 0x1560a40 is
synthetic. Set splits, removals, comparisons, the timestamp conversion
and both division widths use the pinned instructions. Only the rebuilt
comparison code runs natively.

## Gaps

The clock probe uses the licensed Chrono version already resolved by the
exchange build. [negative.json](negative.json) retains all nine distinct
unlinked bodies from 74 builds, flags and offsets differing from the
217-byte target. The default library gives 215 bytes. No masks or byte
credit. The original Chrono version and code generation remain open.

Callers supply the spot name from the matching metadata row because
SpotTokenMeta currently contains decimals only. The Rust default is a
blank state. The time input for cc is the existing block clock in
milliseconds. Other selectors, synchronization, complete payload
comparison, diagnostics, allocation failures and process behavior on
division faults remain open. Unsupported is a Rust-only result after
selection. Callers can supply an external handler via vote_global.
No full dispatch, runtime, byte identity or whole-node claim follows.
