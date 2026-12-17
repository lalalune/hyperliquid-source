# RE-010 #3920 · Which DEX states admit quote-token migration?

Component dex-registry, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 27ef47270a092c9403fa4ed8f2e166cf2845476a.

## Evidence

Change types: non-ui

Runtime logs: [Offline trace](offline.log). From patched root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/migration-admission/replay.sh`.
Python 3.12.3, Capstone 5.0.7, binutils 2.42, Rust/Cargo 1.95.0,
locked offline debug tests. Static ELF VAs only. No captured execution.

Proof of change: In FDE 0x2c47660..0x2c4d2e9 raw 16 selects 0x2c47777
via table 0x60a7a8. Scope starts with length <=100 and successful
0x2c47cb6 lookup (slot 0x64e6a68 relocates to 0x446af70).
The +0x378 Main sentinel yields 0x156 before any permission check.
Otherwise 0x2c480f2 indexes signed offsets at 0x60a7f0 with byte +0x468.

| State | Destination | Observed effect |
| --- | --- | --- |
| 0 Na | 0x2c48109 | 0xf0, 21 bytes from 0x60e990 and overlapping immediate at +13, perp DEX not disabled |
| 1 UserDisabled | 0x2c481aa | CL=21, zero list length, jump to 0x2c4839a |
| 2 ValidatorDisabled | 0x2c48156 | 0x178 |
| 3 M | 0x2c48160 | 0xf0, 25 bytes from overlapping loads at 0x60e9ae and 0x60e9a5, perp DEX already migrated |

State 1 bypasses the ordinary disabled check. Owner equality goes to
0x2c485b2. Other callers pass CL in EDX to 0x469e170 with failure
0xf4. [Permission names](../../dex-registry-sub-deployers-115/name-table.tsv)
bind slot 21 to migrateDexQuoteToken. Rust projects these outcomes to
typed errors or an authorized schema in src/dex-registry/src/registry.rs.

Test results: Base logic with only the three enum names added for
compilation rejects the user-disabled owner. Patched tests/integration.rs
covers four states x owner, migration delegate, oracle delegate and stranger,
plus Main and unknown PDI. 7/7 tests pass. Five of five signed offset
corruptions detected in memory. No claim about invalid discriminants,
mutation after admission, allocation failures, full helper or binary
identity. No masks, registration or gate request. Next trace existing-row
asset registration through raw 0 and 1.
