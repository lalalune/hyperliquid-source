# RE-011 #3922 · Optional blobGasUsed in populated block results

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial red test on e1f94a8595da64f6a3bf0825cae0a3803d403eec with only
the test added. Refreshed base d0bbc0289fe4dbe3cc38b5582dc457c49d9ef3f6
has unchanged evm-rpc sources. Independent MIT change in
src/evm-rpc/src/handlers.rs and tests/handlers_and_routing.rs.

## Observations at ELF virtual addresses

The [parent](../README.md) checks both selectors, the two transaction
views and the populated envelope through 0x260ad6d to 0x299e250.
After hash, 0x299e2ba calls 0x22db990 with the block pointer, before
the transactions check at 0x299e340. At 0x22dbc3a the header writer
tests the qword at +0x10. Zero branches to 0x22dbc6d, the separate
+0x20 option. Otherwise it supplies +0x10 and 11 bytes at 0x5eaad7
(blobGasUsed) to 0x250e570. This tail-jumps to 0x2967920.
Tag 1 loads the u64 at option +8, hence block +0x18.

Callback 0x29fcce0 extracts at least one nibble, shifting right four
until zero using lowercase digits at 0x455d40. It passes 0x4790cd
(length two) to the numeric formatter. The [shared formatting checks](../../RE-011-node115-archive-wei-quoted-hex/README.md)
bind the same descriptor at 0x6021e2, prefix flag and both relocation
slots. 0x2967988 calls 0x25bf160 which writes byte 0x22 at both ends.
Thus a valid None omits the key while Some(0) emits "0x0".

## Offline reproduction from root

Python 3.12.3, GNU objdump 2.42 (-d -Mintel), stable versions in after.log.
The following checks read the capture only as data.

```sh
p=research/work-items/RE-011-evm-block-projection-115/blob-gas-used
(python3 -B "$p/../verify.py" && python3 -B research/work-items/RE-011-node115-archive-wei-quoted-hex/verify.py) | diff -u "$p/chain.log" -
python3 -B "$p/replay.py" | diff -u "$p/target.log" -
cargo +stable test --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test handlers_and_routing block_blob_gas_used
cargo +stable test --locked --offline --manifest-path src/evm-rpc/Cargo.toml --test handlers_and_routing
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

before.log and after.log retain test output from the running line.
The first command with Cargo failed on missing zero before the fix.
All 16 cases now pass across both selectors and views, including absence,
zero, mixed digits and u64::MAX with a distinct adjacent value.
All seven routing tests pass. The dependency global-constants warns of
an unused import. Stable rustfmt reports pre-existing differences outside
the additions. target.log retains unmasked windows and rejected changes
to slot, branch, key and payload offset. No runtime or byte equivalence
claim. Only supplied valid headers are covered. Archive population,
other fields and serializer failures remain open. Next trace the adjacent
option from archive decode to output. No gate changes.
