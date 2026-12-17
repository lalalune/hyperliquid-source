# RE-011 #3922 · Optional receipt blobGasPrice

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial test base 9d3d8090c07c4a2f917f0c0b1bd55335d88df662.
The EVM RPC source was unchanged on refresh to
279c6620a4a5da6ac6a9a5d2af2c8c597ea6bcce.

## Observations and interpretation

The [parent verifier](../verify.py) binds eth_getTransactionReceipt
to the receipt writer at ELF VA 0x299db20 via 0x260a93c.
For eth_getBlockReceipts, 0x2a0615b loads the method and 0x2a0616f
calls 0x2d02da0. The tables at 0x6450938 and 0x6450a88 have relocated
callbacks at +0x18 to 0x2dd5d00 and 0x2d0d290. The latter calls
0x22d20c0, reaching 0x260b560 and the same writer for first and
subsequent entries at 0x260b778 and 0x260b7d0.

At 0x299de29 the writer ORs the first two receipt words. Zero skips
the entire key. Otherwise it passes the receipt pointer and the 12 bytes
at 0x601d8d to 0x2596350. Its tail jump to 0x29a0440 tests bit zero
and for tag one reads 16 bytes at +0x10. Callback 0x29fcf00 uses
both halves when the high half is nonzero. Both loops extract lowercase
hex nibbles before checking termination, including one digit for zero.
The [formatter trace](../../RE-011-node115-archive-wei-quoted-hex/README.md)
explains the same descriptor at 0x6021e2 and prefix flag at 0x167e9d0.
0x25bf160 wraps the formatted text in quotes.

This supports Option<u128> for supplied valid receipts. The patch covers
serialization only. Deriving the price and establishing which archived
transactions supply it remain open. No malformed native tags, runtime
behavior or binary equivalence were tested.

## Replay

From the repository root after make fde-index, [static.log](static.log)
retains selected bytes with symbol labels and trailing spaces removed.

```bash
set -eu
bin=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $bin" | sha256sum -c -
python3 -B research/work-items/RE-011-evm-receipt-selection-115/verify.py
objdump --version | head -1
cargo +stable -V
rustc +stable -V
grep -E '^0x(299db20|2596350|29a0440|29fcf00|260b560|25bf160)\b' work/index/node-115-fde.tsv
readelf -rW "$bin" | grep -E '^000000000(6450950|6450aa0|64dfa00) '
for span in 60244a:60245e 601d8d:601d99 6021e2:6021e8 455d40:455d50 4790cd:4790cf 5f144c:5f144d; do
  objdump -s --start-address=0x${span%:*} --stop-address=0x${span#*:} "$bin" | grep '^ ' | sed 's/ *$//'
done
for span in 2a0615b:2a06174 2d02e08:2d02e0f 2dd5d8c:2dd5d93 2d0da1b:2d0da20 22d224e:22d2253 260b778:260b77d 260b7d0:260b7dc 260a93c:260a941 299db2a:299db2d 299de29:299de59 2596362:2596365 259639f:25963a4 25963c2:25963d6 29a044b:29a04b9 29fcf00:29fcfa4 25bf177:25bf188 25bf264:25bf278; do
  objdump -Mintel -dw --start-address=0x${span%:*} --stop-address=0x${span#*:} "$bin" | sed -En '/^ +[0-9a-f]+:/ {s/ <[^>]*>//g;s/ +$//;p;}'
done
```

[Before](before.log) uses the new receipt member and fixtures with the
original format_receipt_json. The same test [after](after.log) covers
absence, zero, 0xab, 2^64 and u128::MAX through both methods.
Two existing fee history fixtures only initialize the required member
to None. [Suite summaries](checks.log) cover all 73 passing tests.
The existing global-constants unused import warning remains.

```bash
cargo +stable test --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test handlers_and_routing receipt_blob_gas_price -- --exact
cargo +stable test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
```

## Relative order of the receipt fields

On #115 the call at 0x299dcf7 enters 0x298a370, where 0x298a429
loads `cumulativeGasUsed` and 0x298a449 loads `logs`. Only after that
call succeeds does the outer writer emit `transactionHash` and continue
to `gasUsed` (0x299dda7), `effectiveGasPrice`, optional `blobGasUsed`
and optional `blobGasPrice` (0x299de29). The [order replay](order.log)
retains the key bytes, calls, failing test and corrected replay.

The new field follows all fields currently modeled by `RpcReceipt`.
The pre-existing writer still emits outer fields ahead of the inner
receipt and omits other native keys. Full wire order remains open.
For both methods the test checks the raw key positions, omission on
absence and byte-for-byte recovery of the absent response after removing
only the quoted price. The price used has both 64-bit halves set to one.

Static replay with GNU objdump 2.47 and the existing FDE index

```bash
set -eu
bin=artifacts/node/115/hl-node
sha256sum "$bin"
objdump --version | head -1
grep -E '^0x(298a370|299db20)\b' work/index/node-115-fde.tsv
for span in 601976:601987 459e60:459e64 601d47:601d56 601d6a:601d99; do
  objdump -s --start-address=0x${span%:*} --stop-address=0x${span#*:} "$bin" | grep '^ ' | sed 's/ *$//'
done
for span in 299dcf7:299dd24 298a429:298a462 299dda7:299de59; do
  objdump -Mintel -dw --start-address=0x${span%:*} --stop-address=0x${span#*:} "$bin" | sed -En '/^ +[0-9a-f]+:/ {s/ <[^>]*>//g;s/ +$//;p;}'
done
```
