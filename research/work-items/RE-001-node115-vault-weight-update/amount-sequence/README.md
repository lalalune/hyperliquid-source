# RE-010 #3925 ordered amount effects in the weight prepass

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 1c264f1c5bee8b06985a35a90f2cf17b16b51451.

## Evidence

Change types: non-ui

Proof of change: The preceding amount-stores increment requires resolved
stores and leaves default handling to callers. In
src/node115-vault-weight-update/amount.rs lookup_amount now sequences
address reads, eager default access, conversion and reporting. The probe
uses it inside WeightChange::prepare_with_lookups for one positive owner
lookup. Existing consumers are unchanged.

Runtime logs: offline.log covers the complete ELF VA FDE
[0x44a9430,0x44a97af), including the two cold initializer arms.
The sibling amount-prepass packet binds both incoming calls. Both lookups
(A at 0x4716be0 and B at 0x4716cc0) precede a dword state test, before
CMOVNE selects hit or default. Nonzero states call slot 0x64df9f0
(I and J) even on hits. The state check and any actual initialization
belong to each default accessor. C/D indicate the cell/default input to
0x3beb980. M is the third lookup via 0x64e6498, E the optional conversion
at 0x3694920. All three lookups use the same 20 bytes.

Carry at 0x44a96a3 reports U with 0x6487460, then saturation precedes
unsigned division by 100 (see vaults-amount-helper-115/divisor-check.tsv).
Signed overflow at 0x44a96c4 reports S with 0x648ba50 before clamping to
i64::MAX. Both use 0x4524e40. These effects survive the caller discarding
the aggregate. There are no direct persistent heap writes observed by the
static evaluator. Effects inside supplied calls remain open.

## Reproduce

From repository root, versions and source hashes in tests.log, Capstone
version in offline.log, unchanged lock and default linker, run

```sh
d=research/work-items/RE-001-node115-vault-weight-update
c=src/node115-vault-weight-update
PYTHONPATH=tools python3 -B $d/amount-sequence/replay.py
PYTHONPATH=tools python3 -B $d/amount-stores/replay.py
cargo test --offline --locked --manifest-path $c/Cargo.toml
cargo test --offline --locked --release --manifest-path $c/Cargo.toml
python3 $d/verify.py
python3 $d/amount-prepass/replay.py
sha256sum -c $d/amount-sequence/MANIFEST.sha256
```

Test results: 1,152/1,152 matching signed returns and ordered traces at
each rustc opt level 0 and 3. The five fixture bits independently toggle
cell hit, first cold state, balance hit, second cold state and third key.
The evaluator reads signed fixtures as two's complement words. Miss-only
first initialization loses 288 events. Reversing reports changes 60 traces.
Eight tests passed per profile and both builds matched the 11,250 prepass
traces. Logs trim trailing spaces and redact the checkout prefix.

## Limits

Only the independent Rust and static Python evaluator ran. Single-entry
maps, identity base stub, supplied third lookup, conversion, returning
initializers and diagnostics. No native ABI, allocation, synchronization,
unwind or compiled identity claim. No masks, registration or gate requested.
Next verify the third lookup at 0x369a210 including its miss state effects.
