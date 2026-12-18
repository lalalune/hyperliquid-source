# RE-001 #3929 · Validator stream risk-free rate writer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c4898211e5. Static ELF virtual addresses. ABCI allocation,
one previously unattributed s3 FDE. No gate change.

## Observations

The writers at 0x55fc350 and 0x55fcdf0 pass +0x4360 and +0x37f0
respectively at their calls to 0x5671390 (0x55fcb83, 0x55fd623).
That field writer loads validator_l1_stream_tracker from 0x929910
at 0x56713a4 and calls 0x4d7d650 at 0x56713ea. The entire .text
FDE [0x4d7d650, 0x4d7d8af) writes an object with a single key.
Its LEA at 0x4d7d6a4 references risk_free_rate at 0x916b92. It
passes length 14 to 0x510d230, writes a colon and space and calls
0x5a03950 at 0x4d7d6f6. That payload writer has keys v, m, b
(RE-009-i3923-abci-json-field-writers-115). The MessagePack sibling
and the f64 value path are described in RE-001-node115-stream-latest.
The ownership inference follows the checkpoint field path and the
ABCI named checkpoint key in src/node115-abci/src/state/named_checkpoint.rs.

## Reconstruction and controls

The MIT probe follows the validator and latest value model in
RE-002-node115-trading-state-encoders and the field order observed
here. It uses the address adapter and pretty JSON configuration of
RE-001-node115-cloid-tracker-writers. Median, time format, queue and
tree representations and guard types are hypotheses. Two independent
builds give the same 607-byte Rate::serialize. The build warns that
Tree and Queue are never constructed. Only serializer symbols are
requested. Neither executable is run.

Comparison against node #115 gives 550/607 raw bytes and 543/543
stable bytes equal. The only masks cover seven PLT32, five PC32 and
four GOTPCREL compiler relocations, four bytes each with addend -4.
census.json records the object bindings, target operand bytes,
unmasked comparison, raw caller blocks, helper bodies and CFI.
It checks the key bytes, calls, memcpy GLOB_DAT, panic slots and
the three serde_json/src/ser.rs panic locations by suffix, line
and column. The original path prefixes differ. The CIE and CFA match,
with no LSDA or vtable calls here. Shortening the frame fails.
A bit flip at every stable position breaks agreement. Changing each
masked operand preserves normalized agreement and breaks its binding.

A second 607-byte writer, 0x4d7dbd0, fails on offsets 95, 160, 162,
163 and 165 after masking. The key length is 13 there and the value
call uses different argument registers. Its key and value targets
are different too. The registrar credits only the rate writer.

The reserve helper at 0x5963a10 matches outside relocations. The
compiled key writer is 1046 versus 520 bytes, the median writer 874
versus 669. No credit for these callees or panic implementations.
The nested serializer and actual configuration still need independent
closure. No linked placement or component identity claim.

## Reproduce

Linux x86-64, Rust/Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7.
Locked serde 1.0.229, serde_json 1.0.154 with raw_value and
unbounded_depth, chrono 0.4.45 and impl-serde 0.4.0. Opt-level 3,
overflow checks, ThinLTO, 16 codegen units, saved objects, LLVM
inline threshold 450 on the probe crate. The comparator uses the
ELF reader of RE-002-node115-json-l1map-pair-seq.

```sh
p=research/work-items/RE-001-node115-validator-rate-writer
python3 -B "$p/census.py" work/rate-clean --build
python3 -B "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation adds --write to the census and --register to
the registrar before make catalogue.
