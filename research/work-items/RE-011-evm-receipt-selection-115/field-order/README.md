# RE-011 #3922 · Relative receipt key order in EVM JSON-RPC

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `3c6247f897a87e8b44e247e16845c11f529dedf7`, refreshed to
`751a7625d5d3e169f792525d60779c8e720b02cc` with unchanged evm-rpc and
receipt packet. The [prior change](../blob-gas-price/README.md)
`cfca3de1b42518f692e0399ace168f3c966113eb` established optional price
placement. This comparison excludes that key.

## Static observations

[Selected bytes](static.log) use ELF link-time VAs. The [parent
verifier](../verify.py) covers the populated eth_getTransactionReceipt
path. Its call at 0x260a93c and both eth_getBlockReceipts calls at
0x260b778 and 0x260b7d0 target 0x299db20. The block method registration
at 0x2a0615b uses 0x2d02da0. Callback slots 0x6450950 and 0x6450aa0
resolve to 0x2dd5d00 and 0x2d0d290, leading through 0x22d20c0 to 0x260b560.

At 0x299dcf7 the shared writer calls 0x298a370. The comparison at
0x298a3a0 selects root for tag 1. The other arm loads status at
0x298a400 and calls 0x250e790. Success continues to cumulativeGasUsed,
logs and logsBloom at 0x298a429, 0x298a449 and 0x298a46f. Only a zero
return at 0x299dcfc reaches the transactionHash write. The following
key loads at 0x299dd32, 0x299dd57, 0x299dd79 and 0x299dda7 select
transactionIndex, blockHash, blockNumber and gasUsed in that order.

## Comparison

This implies the three modeled inner keys precede transactionHash on
the successful status path. The change reorders format_receipt_json
arguments and keys together. The test uses the seeded transaction and
its one-entry block. parse_object appends entries in wire order, so the
comparison projects eight keys from the receipt object without counting
duplicate names inside its populated log. The [base failure](before.log)
shows both observed orders, transaction first and block second. The
[same test](after.log) passes with the patch. The [offline suite](suite.log)
passed 92 tests, including both existing price tests. The refreshed run
also passed 92 tests with identical static evidence. The global-constants
unused import warning persists. Stable rustfmt --check reports identical
pre-existing differences on both files before and after.

## Replay

From repository root after make index fde-index, capture static.log with
the following commands. FDE extents are context only. The disassembly
filter removes symbol annotations and trailing spaces. No byte masks.

```bash
set -eu
bin=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $bin" | sha256sum -c -
python3 -B research/work-items/RE-011-evm-receipt-selection-115/verify.py
uname -sm
python3 -V
objdump --version | head -1
cargo +stable -V
rustc +stable -V
sha256sum src/evm-rpc/{Cargo.lock,src/handlers.rs,tests/handlers_and_routing.rs}
grep -E '^0x(260a740|260b560|298a370|299db20)\b' work/index/node-115-fde.tsv
readelf -rW "$bin" | grep -E '^000000000(6450950|6450aa0) '
for span in 60244a:60245e 45a070:45a074 5f3ecd:5f3ed3 601976:601987 459e60:459e64 601987:601990 601d47:601d56 451910:451920 601d56:601d5f 601d5f:601d6a 601d6a:601d71; do
  objdump -s --start-address=0x${span%:*} --stop-address=0x${span#*:} "$bin" | grep '^ ' | sed 's/ *$//'
done
for span in 2a0615b:2a06174 2d02e08:2d02e0f 2dd5d8c:2dd5d93 2d0da1b:2d0da20 22d224e:22d2253 260b778:260b77d 260b7d0:260b7dc 260a93c:260a941 299dcf2:299ddc3 298a39c:298a3a6 298a3c1:298a3da 298a3e0:298a488; do
  objdump -Mintel -dw --start-address=0x${span%:*} --stop-address=0x${span#*:} "$bin" | sed -En '/^ +[0-9a-f]+:/ {s/ <[^>]*>//g;s/ +$//;p;}'
done
```

Run the first command with only the test diff applied to the base
(exit 101), then with the formatter change (exit 0). Logs retain the
test harness output from "running 1 test" onward. The suite excerpt
retains warnings, test binary names and results.

```bash
cargo +stable test --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test handlers_and_routing receipt_field_order_both_methods -- --exact
cargo +stable test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
```

The host used Cargo and rustc 1.97.1. Pinned 1.95.0 validation remains
with integration. No captured execution, full response comparison,
compiled identity or gate change. The root arm and additional native
keys remain unmodeled. Next trace the logsBloom payload passed at
0x298a483 to determine its encoding.
