# tokenDelegate integer widths and validator order

Working base 0f145932a70adf569210f58ad7047a2e194cb19b.
Action word 0xa8 selects slot 34 at 0x609664. The arm at 0x2bcc5f8
advances by eight and supplies type and tokenDelegate to the call
at 0x2bcc65d into [0x2408af0,0x2408f76). The record needs 78 bytes.
After the word, the four signature chain ID limbs begin at offset 0,
wei at 32, nonce at 40, validator at 48, chain at 68 and flag at 69.

The seven entries (87/97) begin with type, signatureChainId and
hyperliquidChain. At 0x2408ca2 the validator address feeds the fixed
width formatter via 0x64e4d08 (same slot as builder-fee-address).
The wei load at 0x2408d55 feeds 0x25e9f10. The boolean load at
0x2408d72 feeds 0x226a340. Nonce loads at 0x2408db5 and reaches
0x2459630 last. The indirect formatter is modeled in this replay.

Test results: 19 tests per profile. 400/400 static outputs matched,
crossing ten unsigned boundary values for each integer, two modes and
both flags. Chain varies across all four values. Leading-zero validators
retain 40 hex digits. 1600/1600 short, bad chain, bad flag and high-word
inputs rejected. Next check sendAsset string order and amount helper.

## Reproduce

RE-005 #3912, action-wire. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust in src/node115-signed-action-four-field/src/string_record.rs,
unchanged component Cargo.lock. From repository root with Python assertions enabled

```sh
p=research/work-items/RE-005-node115-delayed-action-wire/token-delegate-order
python3 "$p/compare.py" | diff - "$p/offline.log"
for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Runtime logs: offline.log includes versions, ELF VAs (code file offset VA
minus 4096), dispatcher prefix, selected arm and complete body disassembly,
sample outputs and SHA-256 over newline-joined results. Uses adjacent
builder-fee-address, usd-send-withdraw and wei-record-dispatch drivers,
string-record-bodies/probe.rs (rustc -O --edition=2021) and RE-015 static
x86 interpretation with synthetic buffers and successful writes. Allocation
and copies modeled. No captured execution.

Proof of change: before.log retains the first mismatch from the same
comparison on the base Rust. tests.log retains both profiles. Rejections
define safe adapter behavior only. No compiled comparison, masks, full
helper or relocation closure, signing, registration or gate claim.
