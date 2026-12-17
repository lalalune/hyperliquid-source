# RE-010 · Perpetual fee recipients

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which users are credited after the [two account writes](../RE-010-node115-exchange-perp-fill-positions/)?
The exchange now follows the slot at 0x4486584 through 0x4479590
and 0x4477930. See `src/exchange/src/perp_distribution.rs`,
`perp_fill_positions.rs`, `orchestrator.rs` and the shared ordered
FeeRoutes traversal in `src/action-dispatch/src/vault.rs`.

## Observations

0x44795b2 saturates the sum of the two signed distribution lanes
and keeps it at stack +0x80. 0x44795dc requires both lanes to be
nonnegative and DEX +0x378 to differ from signed minimum before
making the separate first payment. The pointer at +0x4a0 selects
the [schema](../dex-registry-hip3-limits-schema-state-115/).
0x2bc18d0 reads deployer +0x70. 0x2bc19fc and 0x2bc1a06 bind the
optional fee recipient at +0x99 and +0x9a. 0x4479617 pays the first
lane to the configured recipient or deployer. The second goes to
the all-fe address. If either lane is negative the entire signed
sum goes to all-fe.

For main, 0x4479649 reads the remainder user from tracker +0x98.
The +0x48 container has 32-byte entries with a 20-byte user and
rate at +0x18. The ring can wrap. 0x4479735 converts the original
sum once. 0x44797dc multiplies by each rate, converts nonfinite to
zero and truncates with signed clamping. 0x4479835 subtracts this
payment with saturation before calling 0x4477930. 0x44798d3 pays
the remaining balance. 0x4477b23 and 0x4477b45 mark the recipient
touched and add to cross cash with saturation, even for zero.
Case 0 pays 446, 892, 1785 and 448 from 3571. Case 7 directs all
four payments to one user.

0x44798e5 multiplies the original sum by DEX +0x4e0. A converted
signed minimum reaches the non-returning 0x4479a11 branch. Otherwise
the amount clamps to ±0x147ae147ae147ae before 0x4479985 adds it
with saturation to tracker +0x178. Rust checks the stop before
publication and returns InvalidLayout. Native payments precede that
stop. The guarded Rust error state is outside the success claim.

## Integration and bounds

Exchange::settle_perp_fill uses AccountState.vaults for the main
price and starting main aggregate, sharing the result with vault
actions. Named DEX prices and aggregates live on the selected
clearinghouse. The fee configuration and converted sum are global.
The two position changes precede ordered recipient credits, which
can alias either trader. The lower-level apply_perp_fill_positions
continues to accept an independent clearinghouse snapshot.

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-distribution/verify.py`.
The digest-checked offline interpreter compared 2,719 distributor
calls including 228 converted signed-minimum stops. Normal returns
compare ordered recipient and amount pairs, seven balances and
touched flags, plus the converted counter. The 384 integrated cases
feed the fill produced by 0x23f5460 to 0x44859a0 and continue into
the actual distributor. They compare charges, DEX totals, payouts,
both participant balances, protocol balance and the fee counter.
The isolated distribution tests include repeated addresses, ring
wraps, nonfinite inputs, rebates and saturation. There are 14
detected single-byte changes.

Static interpretation uses the preceding packet's account and
allocation models. User lookup, set storage and diagnostics have
hooks. The ring traversal and recipient arithmetic use target
instructions. Tree-backed routing, allocator state, logs, fault
side effects and subsequent order-book processing remain outside
these comparisons. No target process was run. Raw outputs remain
under ignored work.
