# RE-005 #3912 action-wire delayed sendToEvmWithData

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base 1af2615036670a187b327c55e97b8e88d1faa72f. Independent MIT Rust
src/node115-signed-action-four-field/src/delayed.rs tested SHA-256
847413a36a7473825bb3be3b951f2602820be3245bf99abbccaefef930477eb6.
Cargo.lock 5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f.

## Evidence

Change types: non-ui

Proof of change: tag 209 selects slot 75 at 0x609708. Arm 0x2bcc3b9
skips the tag and passes the body to 0x240f270. After type, signature
chain ID (four reversed and byte-swapped limbs at body+128) and chain
(+181), the writer reads four consecutive 24-byte descriptors. 0x2458f9c
tests the byte at +180 for base58. The low byte alone controls this
branch despite a dword load. The destination id at +176 precedes gas
at +160 on wire. At 0x240f586 the writer passes body+96 to 0x245b4b0,
which emits a conditional data key then tail jumps to 0x22781c0 using
name length 11. This connects the evm-raw-data binary/hex projection.
Nonce at +168 comes last. Both containers have 12 entries.

Test results: before.log retains the base summary and first failure.
The new projection matched 128 direct binary and 256 delayed outputs
across 32 flag combinations, four chains, both encodings and eight
lengths from empty through bin16. Both 0x2755900 and 0x2755c50 agreed
in every delayed case. All 4864 malformed probes rejected. Rejecting
invalid selectors, truncation, excessive sizes and inaccessible spans
is snapshot policy. 37 Rust tests passed per profile. evm-raw-data
replayed unchanged. Initial catalogue-check flagged shared README.md.

## Reproduce

From repository root with versions in offline.log. The static instruction
model uses synthetic memory. The probe uses rustc --edition=2021 -O via
wei-record-dispatch/check.py. Run compare.py against base source to
reproduce before.log (pairs and AssertionError lines).

    q=research/work-items/RE-005-node115-delayed-action-wire/send-evm-data
    python3 -B "$q/compare.py" | diff - "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Runtime logs: tests.log (checkout prefix removed) and offline.log with
raw dispatch, FDE bounds, selected helper instructions and output hashes.
Text file offsets equal VA minus 4096. No captured execution, signing,
compiled comparison, masks, allocation or transitive helper closure.
No gate or registration proposed. Next inspect the delayed linkStakingUser arm.
