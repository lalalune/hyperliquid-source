# Agent abstraction has a nine-byte minimum record

Working base 63aab9056c0cf4ffa8eaa5137366ec5818a481ee.
Word 0xd4 selects slot 78 at 0x609714 and arm 0x2bce399.
The call at 0x2bce3fe passes record+8 into [0x240e970,0x240ea78).
At 0x240e9f8 movzx consumes one byte. At 0x240ea0e the call to
[0x24596c0,0x2459998) supplies abstraction (0x5ed60f, 11 bytes).
The rel32 table at 0x5ed130 selects e/i/z/u/p. Only type and
abstraction appear, with 82/92 headers for map/array.

Test results: 18 tests per profile including every selector byte.
320 interpreted cases cover both modes and five valid selectors with
varied prefixes and room. All 640 Rust comparisons matched at minimum
length and with trailing state. All 960 truncated, out-of-domain and
high-word corruptions rejected. The interpreter borrows user buffer
fixtures but replaces entry, data, key and variant for the agent.
Next check tokenDelegate address and integer ordering.

## Reproduce

RE-005 #3912, action-wire. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust in src/node115-signed-action-four-field/src/string_record.rs,
unchanged component Cargo.lock. From repository root with Python assertions enabled

```sh
p=research/work-items/RE-005-node115-delayed-action-wire/agent-abstraction-byte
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
