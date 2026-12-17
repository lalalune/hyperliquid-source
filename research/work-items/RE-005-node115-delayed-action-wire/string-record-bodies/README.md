# RE-005 action-wire · String lengths in two delayed action bodies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference revision `995e1fd02d7897b2e3bcf67dd0df4e82ba047d32`.
Independent MIT Rust in `src/node115-signed-action-four-field/src/string_record.rs`.

## Reproduce

From root on Linux x86-64 with the tool versions in offline.log, run

```sh
d=research/work-items/RE-005-node115-delayed-action-wire/string-record-bodies
python3 "$d/check_strings.py" | diff - "$d/offline.log"
cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Replay uses the adjacent wei-record-dispatch/check.py ELF reader, arm decoder,
saved sample loader and rustc -O edition 2021 build helper with this packet's
probe.rs. Only reconstructed Rust runs. No captured instruction execution.

## Evidence

Change types: non-ui

Test results: Eight tests passed on base. Eleven pass including marker widths,
truncation, selector and snapshot boundaries. No dependency changes.

Proof of change: The earlier wei constructor could represent neither string
body. In the dispatcher at 0x2bcbbf0 (see adjacent packet), table 0x6095dc
slots 53 and 51 bind words 0xbb and 0xb9 to 21-byte convertToMultiSigUser
and 16-byte usdClassTransfer. Both pass the action plus eight to their
body. The log gives original bytes at ELF VAs (.text file offset VA minus
0x1000, .rodata VA equals offset), selected calls and complete FDE hashes.

| Body | Header map / array | String | Byte +64 | Byte +65 |
| --- | --- | --- | --- | --- |
| 0x2410010..0x24103c4 | 85 / 95 hex | signers | chain | unused |
| 0x240ad50..0x240b16b | 86 / 96 hex | amount | toPerp | chain |

Offsets above are body relative. Both read chain ID limbs from +24..+56
and nonce at +56. At 0x2410211 and 0x240af50 they pass +8 pointer and +16
length to 0x25e8bf0. Its comparisons select 32, 256 and 65536 as transitions.
The extra boolean goes through 0x226a340, OR with 0xc2 for inputs 0 and 1.

Runtime logs: offline.log compares the complete Rust outputs including
prefixes against the pre-existing RE-015 static model with ELF-derived names.
343/343 signers and 336/336 transfer successful cases match. The aggregate
hashes frame each result with its little-endian u64 length in generation order.
Separately, restoring the synthetic tag and name in the Rust output matches
all 14 and 13 retained successful lengths and SHA-256 values respectively in
RE-015-signed-action-rmp-encoders-115/signed-action-cases-sample.tsv.
All 679 zero-capacity substitutions preserve the bytes. Raising length by
one past the supplied snapshot fails closed for all 679.

## Results and limitations

This models raw writes, including synthetic non-UTF8 bytes. No input validation
of JSON, addresses or amounts is implied. Rejecting an unresolved nonempty
span, length above u32, wraparound, invalid selector or short record is a
safe adapter choice. No claim about native malformed-memory behavior.
No allocator, injected failure, compiled identity, masks, registration or
gate claim. Next trace the two independent string spans and time field of
0x2412830 through the same dispatcher.
