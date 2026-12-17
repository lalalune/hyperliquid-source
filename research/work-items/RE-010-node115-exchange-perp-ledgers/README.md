# RE-010 · Shared balances during perpetual order placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Which ledger values are live at matching and on return to the account
wrapper? The previous [order-account](../RE-010-node115-exchange-placement-accounts/)
comparison held risk and balances fixed. A deposited amount has to
reach both the [next decision](../RE-010-node115-exchange-perp-retry/)
and the restoration calculation. A completed fill can change the
quantity available to withdraw even with no change in spot holdings.

## Observations

1. The 0x2c3a010 path reaches 0x2a88af0, 0x2c3cb80 and 0x2a88380
   in sequence on admitted wrapped orders. A rejected market still
   restores. Class two uses the two calls to 0x2a83ef0 at 0x2c3a2bd
   and 0x2c3a39d for enabled named markets. The flag is read again
   before the return leg.
2. 0x2a8447d and 0x2a84500 enter the
   [balance writer](../RE-010-node115-account-ledgers/). The +0x48
   user word and +0x4a8 DEX total change independently. In the return
   path, 0x447c421 and 0x446be39 read that same account through
   0x3beb980. Its initial value at 0x3beba23 is the new +0x48.
   A cross quantity contributes signed size times oracle. At
   0x448b868..0x448b87d mode four selects the smaller of position
   leverage and DEX +0x509 for the magnitude division.
3. 0x447c474 takes the order margin from the +0xa8 lookup's +0x48,
   multiplies it by 1.01, truncates and subtracts it after the
   position requirement. 0x447c583 reads the nonzero count, which
   [position writes](../RE-010-node115-exchange-perp-fill-positions/)
   change at 0x4206f98..0x4206fcf. Retaining a position with size
   zero leaves this test clear. Case 11 distinguishes ring length
   from count by observing the number of attempted legs.
4. In case zero the sweep leaves DEX balances 101 and 687, spot
   total 14 and hold 5. The controlled market changes named cash
   by −70, sets size 15 at oracle 5 and changes the reserve to 101.
   The resulting cross value is 692. Requirement 18 and reserve 102
   leave 572 available. Withdrawal leaves cash 45 and spot total
   57,214. Case 7 changes only the isolated tag and leaves cash 102.

## Implementation and replay

`src/action-dispatch/src/account_preparation{.rs,/ledger.rs}` provides
the two mutable ledger fields and checks for nonzero positions.
`src/exchange/src/{perp_ledgers,placement_accounts,perp_retry,perp_fill_size,perp_remainder,lib}.rs`
propagates transfer changes at the wrapper boundaries and publishes
participants and fee recipients after settlement. Reservation release
publishes before the next decision. Updated rows retain their position
in the quantity ledger. A new position goes at the head. Customers of
the live book must supply coherent initial DEX and margin views, oracles,
caps and terms. Trace-only books provide no mutable ledger.

Run `python3 -B research/work-items/RE-010-node115-exchange-perp-ledgers/verify.py`.
The interpreter follows the real transfers, availability, margin and
reservation reads in one memory image. The controlled market operation
replaces matching with deterministic changes to cash, one position and
order reserve. Hooks supply indexed storage, empty events, memory
operations, group allocation, diagnostics and non-vault paths. The
comparison includes both cash words and DEX totals, spot total and
hold before the operation and after restoration, reply, operation
depth, admission and movement counts. Rust additionally compares its
two views of cash, aggregate, positions and reserves. Raw projections
are in ignored `work/exchange115/perp-ledgers/`.

1,225 cases matched, including 159 window rejections, 266 rejected
operations and 800 successes. Sixteen single-byte changes affect the
outputs. A class change on index 1 was invisible because both classes
used the same route. Index 15 distinguishes the flags. An early
random fixture with zero leverage cap reached division by zero at
0x448b85a. The successful domain uses positive divisors and caps.
The integration test in `src/exchange/tests/trading.rs` initially
zeroed only one of the maker's cash views between batches. After
updating both, the live reservation adds a shortfall movement to
the sweep and deposit. A separate wrapped-taker test checks two
orders, seven moves and −7,500,000 retained cash against 200 lots.

This establishes the ordinary root and named quote-zero paths for
the tested account layouts. Token-specific prices, BLP mutation,
secondary counter values, populated hash storage, timed variants and
a complete uninterrupted placement through matching remain separate.
No captured node execution or new milestone credit.
