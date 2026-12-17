# RE-011 #3922 · Independent excessBlobGas on populated blocks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This extends the [blobGasUsed trace](../blob-gas-used/README.md) in
src/evm-rpc/src/handlers.rs. The [parent packet](../README.md) binds
the hash and number selectors to the same header writer for both
transaction views.

## Observations

At 0x22dbc42 a missing blobGasUsed branches to 0x22dbc6d. Success at
0x22dbc64 also reaches that instruction. It checks a separate option
at header +0x20. A zero tag skips to 0x22dbca0. Otherwise 0x22dbc7c
loads 0x5eaae2, length 13 at 0x22dbc8d, spelling `excessBlobGas`.
The call at 0x22dbc92 uses the same 0x250e570 as the preceding key.
Its tail jump reaches 0x2967920. For tag one, 0x296792d reads option
+8, hence header +0x28. The formatter at 0x29fcce0 emits at least
one lowercase hex digit. The [quoted hex packet](../../RE-011-node115-archive-wei-quoted-hex/README.md)
covers the descriptor and prefix. The key is absent for None, while
Some(0) yields the string "0x0". Both fields can appear independently.

## Static replay

[static.log](static.log) keeps selected ELF VAs and bytes. Unwind spans
come from the #115 FDE index. Symbol labels and trailing spaces are
removed. Run from the repository root with GNU binutils 2.47.

```bash
set -eu
bin=artifacts/node/115/hl-node
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
objdump --version | head -1
grep -E '^0x(299e250|22db990|250e570|2967920|29fcce0|25bf160)\b' work/index/node-115-fde.tsv
for span in 5eaad7:5eaaef 455d40:455d50 4790cd:4790cf 5f144c:5f144d; do
    objdump -s --start-address=0x${span%:*} --stop-address=0x${span#*:} "$bin" | grep '^ [0-9a-f]' | sed -E 's/[[:space:]]+$//'
done
for span in 299e2b7:299e2bf 22db99a:22db99d 22dbc3a:22dbca0 250e58a:250e58d \
    250e5e8:250e5fc 2967928:2967931 2967949:2967973 2967988:296798d \
    29fcce4:29fccf1 29fcd00:29fcd1a 29fcd25:29fcd3f 25bf177:25bf188 25bf264:25bf278; do
    objdump -dw -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$bin" |
      grep '^ [0-9a-f]*:' | sed -E 's/ <.*$//; s/[[:space:]]+$//'
done
```

## Offline controls

The test baseline combines the named fee-history and blobGasUsed changes.
[checks.log](checks.log) pins those source files. The expanded test alone
[failed](before.log) on a number query with used absent and excess 42.
The [fixed test](after.log) checks eight field pairs across both selectors
and both transaction views, retaining the original sixteen combinations.
Three independent substitutions fail. Reading blob_gas_used for both
slots aliases the values, filtering zero loses "0x0", and reversing the
two fragments violates native field order. All 72 debug tests and the
focused release case pass. One existing global-constants import warning
remains. These are synthetic RPC requests with no captured execution,
full header equivalence or gate change.

```bash
export RUSTDOC=$(rustup which --toolchain 1.95.0 rustdoc)
export CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=2
manifest=src/evm-rpc/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$manifest" --test handlers_and_routing block_blob_gas_used -- --test-threads=1
cargo +1.95.0 test --offline --locked --manifest-path "$manifest" -- --test-threads=1
cargo +1.95.0 test --offline --locked --manifest-path "$manifest" --release --test handlers_and_routing block_blob_gas_used -- --test-threads=1
```
