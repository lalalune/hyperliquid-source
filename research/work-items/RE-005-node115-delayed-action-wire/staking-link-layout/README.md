# RE-005 #3912 action-wire staking link and delegation layouts

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 3389c34ef7a70d82f39b22b1bdf61c25495a9b07. Independent MIT Rust
src/node115-signed-action-four-field/src/string_record.rs tested SHA-256
08c6151a8b20ff1bf20289196a9c686b137b0d07ce40e9ad9da6aa35ed18b043.
Cargo.lock 5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f.

## Evidence

Change types: non-ui

Proof of change: native tag 145 selects slot 11 at 0x609608.
0x2bcca03 skips the tag before calling 0x2d3ea40. After type and the
four reversed, byte-swapped signature chain limbs, 0x2d3eb97 selects
body+60 for the chain. 0x2d3ebf6 selects body+40 for user. The indirect
call at 0x2d3ec5d uses widths 42 and 20. The static comparisons support
lowercase prefixed address hex. The isFinalize byte from +61 goes to
0x226a340 and nonce from +32 to 0x25e9f10. Slot 34 instead uses
0x2408af0 with a wei word before nonce, shifting address and selectors
by eight. Rust now shares the six common positions and inserts wei
after validator only on delegation. Required initialized lengths
including tag are 70 and 78 respectively.

Test results: before.log retains the base summary and first failure.
The base matched 480 delegation outputs and rejected every link input.
Both arms now match all 320 direct and 640 delayed outputs, including
paired 0x2755900 and 0x2755c50 results across all 32 flag combinations,
four chains and ten nonce boundaries. All 4480 short record, high
tag byte and invalid selector cases rejected under adapter policy.
38 tests passed per profile. token-delegate-order and send-evm-data
replayed exactly.

## Reproduce

From repository root with versions in offline.log. The static instruction
model uses synthetic memory. The probe uses rustc --edition=2021 -O via
wei-record-dispatch/check.py. Run compare.py against base source to
reproduce before.log (pairs and AssertionError lines).

    q=research/work-items/RE-005-node115-delayed-action-wire/staking-link-layout
    python3 -B "$q/compare.py" | diff - "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Runtime logs: tests.log (checkout prefix removed) and offline.log with
ELF VAs, raw dispatch, FDE bounds, selected helper instructions and
output hashes. Text file offsets equal VA minus 4096. No captured
execution, signing, compiled comparison, masks, relocation, allocator
or transitive helper closure. No gate or registration proposed.
Next trace slot 13 netChildVaultPositions at 0x2768e70.
