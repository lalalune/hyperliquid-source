# RE-010 #3925 · Vault equity with open positions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline interpretation with synthetic state. No captured executable runs.

The [node projection](../../../src/hl-node/src/user_vaults/equities.rs)
rejected every vault with a position. To determine the input to the
summary and follower projections, [equity.py](equity.py) interprets
0x44a9430 on the persistent state of four [three-market
sequences](../RE-010-i3925-vaults-isolated-whole-calls/). It inherits the
call models of that packet. At the handler's own calls the script checks
the three context words against the Main clearinghouse, state+0x80 and
state+0x670. It counts the calls with the new vault's address in RSI.

After every operation from creation onward, the script passes those same
pointers and key to 0x44a9430 and records the signed return value. For each
nonzero position, it repeats the call twice, raising one 64-bit price by
one unit and restoring it before the next probe. Changing +0 does nothing.
Changing +0x20 changes the return value by the signed position size.
The original replies, balances, positions, orders and vault rows still
match the isolated fixture byte for byte.

| Scenario | Vault calls inside handlers | New values | Pairs of price controls |
| --- | ---: | ---: | ---: |
| lifecycle | 22 | 36 | 63 |
| isolated_short | 12 | 19 | 9 |
| isolated_flag_loss | 12 | 20 | 9 |
| three_flag | 11 | 20 | 24 |

The [vectors](../../../src/hl-node/tests/data/vault_position_equity_115.tsv)
store the scenario name followed by one column per operation. A dash marks
the clock step before creation. The [replay test](../../../src/hl-node/src/user_vaults/trading_tests.rs)
stores and restores the ledgers and checks all 95 fresh summary values.
The [projection test](../../../src/hl-node/src/engine/user_vault_equities_tests.rs)
also checks a one-lot long in userVaultEquities, webData2 and webData3,
then removes the leverage record and requires refusal.

The implementation uses the first accumulator of the [base conversion
loop](../vaults-base-conversion-115/). Starting with cash, each market in
key order contributes the signed product of lots and mark, plus the balance
for an isolated position. The existing entry helper checks multiplication
and division and saturates the offset addition. The running sum saturates
at each step, before adding the token-zero term. The position and leverage
records come from separate checkpoint sections, as in Trading::load.
Missing leverage or market data and invalid entry arithmetic fail the query.

Scope is standalone main-DEX valuation. The direct probes exercise the amount
helper, not an HTTP server in the target. Nested vaults, borrow/lend balances
and the ownership of the BOLE helper remain open. No milestone change.

## Reproduction

Run at repository root. Use `--save` only to regenerate the vector file.
[Offline results](offline.log) include filtered Rust output.

```sh
p=research/work-items/RE-010-i3925-vaults-position-equity
python3 -B "$p/equity.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CXXFLAGS="-include cstdint" OPENSSL_LIB_DIR=/usr/lib/openssl-3 OPENSSL_INCLUDE_DIR=/usr/include/openssl-3 \
  CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --offline --locked -j3 --manifest-path src/hl-node/Cargo.toml --lib vault
```
