# RE-005 action-wire · Wei record dispatch in delayed actions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and RE-015 reference revision `5c03735e278e53d954361ab5686127631f058399`.
MIT. Static observation plus independent Rust projection in
`src/node115-signed-action-four-field/src/record.rs`.

## Reproduce

From the repository root on Linux x86-64 with the versions in offline.log, run

```sh
d=research/work-items/RE-005-node115-delayed-action-wire/wei-record-dispatch
python3 "$d/check.py" | diff - "$d/offline.log"
cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The script builds only local Rust with rustc -O, edition 2021, in temporary storage.
It reads ELF sections and FDEs, disassembles selected instructions and regenerates
synthetic inputs with RE-015's deterministic generator. No captured code runs.

## Evidence

Change types: non-ui

Test results: Five baseline tests passed. Eight pass with the record constructor.
See offline.log for the three FDE extents and body hashes, original instruction
bytes, slot bytes, data and differential output. Coordinates are ELF VAs, file
offset VA minus 0x1000 for .text, identical for .rodata.

Proof of change: Previously callers supplied arbitrary type and variant strings
and separated fields. At 0x2755d03 the delayed writer selects +0x10 before
calling 0x2bcbbf0. This dispatcher subtracts 0x86 from the full word, selecting
20 on borrow. Signed relative slots 61 and 62 at table 0x6095dc select
0x2bcd3dd and 0x2bcd532. Each advances RSI by eight, passes type (4 bytes)
and cWithdraw (9) or cDeposit (8) and calls 0x2406120. The body reads
four little-endian limbs, wei at +32, nonce at +40 and chain at +48.
The new constructor consumes only this initialized span. The 57-byte minimum
is a safe slice requirement, not an inferred allocation size. Short input,
non-wei words including 0xe1 and unknown chains return None by design.

Runtime logs: offline.log compares both actual caller headers with Rust and
checks 14 successful retained RE-015 signed-action cases per arm. The sample
uses synthetic headers, so the check restores the sample prefix and header
after checking the canonical header separately. All 28 restored lengths and
SHA-256 values match signed-action-cases-sample.tsv. Shortening either literal
fails the header comparison. Exchanging the two u64 slots changes the bytes
for distinct values. The reference is saved static evidence, not runtime output.

## Results and limitations

No compiled-body match, relocation masks, registration or gate requested.
This covers successful nested writes only, excluding native error paths,
allocation, signing and the rest of the delayed record. Next check the
pointer-bearing signers action at 0x2410010.
