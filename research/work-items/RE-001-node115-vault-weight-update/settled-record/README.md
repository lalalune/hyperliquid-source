# RE-010 #3925 vaults — source record after weight redistribution

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 88cdff1b8f2b834962b8da396b77f87b20f63873. Partial semantics.

## Evidence

Change types: non-ui

Proof of change: The weight crate previously ended at ratio writeback.
WeightChange::settle_transfer in src/node115-vault-weight-update/lib.rs
takes an already prepared change through the caller's two record additions,
auxiliary copy and scaled result. Use this for the admitted path only.
The separate src/vaults deposit model already updates its own counters.
Do not apply those effects twice. No cross-crate migration here.

Runtime logs: offline.log includes the complete caller FDE at ELF VAs
0x44ae810..0x44af2e1. The call at 0x44aee4c passes R14's copied source,
R13 delta, R12 saved initial and R8 auxiliary pointer to 0x44ad9e0.
The owner+0x50 tree or ring lookup resolves the source after return.
The +8 unsigned carry at 0x44aef96 reaches 0x44af19c and location
0x64935b0 before the store at 0x44aef9c. The +16 signed JO at 0x44aefaa
reaches 0x44af1c3 and location 0x64935e0 before 0x44aefb0. Both use
slot 0x64e4ea8. Stores at 0x44aefbc and 0x44aefc2 replace bytes 36..48,
preserving bytes 24..36. The signed conversion and division at 0x44aefd8
and 0x44aefdd feed result+8. Negative amounts already branch away at
0x44aec09. None models exclusion from this method, not a native return.

The static move evaluator uses a synthetic owner amount, available equal
to delta and stubbed debit, credit, reporting and settlement. The selected
path reads the map only after settlement. Supply both post-snapshot rows
using the independent redistribution Fraction oracle and the parent
vacancy layout. Rust starts with the original map and performs both steps.
Compare all 48 bytes of both records, scaled binary64 bits and ordered
post-call reports. Tree and wrapped ring each cover 128 vacant and 256
occupied cases. Both callbacks return normally. This does not exercise
native insertion, allocation, missing-entry traps or unwind.

Test results: 768/768 equal per rustc optimization level, including 112
double reports. Changing the aux destination, wrapping either add or
changing the divisor altered 512, 224, 224 and 672 cases respectively.
tests.log pins versions and current source hashes. No captured execution,
new dependency, normalization, code placement or gate requested.

## Reproduce

From repository root with unchanged Cargo.lock and default linker.

```sh
export PYTHONPATH=tools
p=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
for d in settled-record child-parameters; do
  python3 -B $p/$d/replay.py 2>&1 | sed 's/ *$//' | diff - $p/$d/offline.log
  sha256sum -c $p/$d/MANIFEST.sha256
done
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
python3 -B $p/verify.py
```

Next compare the pre-debit R12 aggregate with the post-credit prepass
using distinct indexed state at the two call sites.

For child-parameters the original log captured both streams. Its README
omitted the stderr redirect. The first stdout-only diff is preserved in
tests.log. It shows the intentional mutation warnings, one interleaved
with the buffered output. The command above includes both streams.
