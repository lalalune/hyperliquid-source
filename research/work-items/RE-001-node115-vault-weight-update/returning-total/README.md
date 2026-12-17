# RE-010 #3925 returning total overflow in vault weights

Vaults, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c.

## Evidence

Change types: non-ui

Proof of change: The checked map continuation stops before mutation on overflow.
The sibling redistribution kernel already models saturation for one scalar.
In src/node115-vault-weight-update/lib.rs, WeightChange::prepare now exposes
the returning diagnostic path before any optional lookup. write_back consumes
the saved operands and saturated sum for occupied and vacant keys. The prior
API still stops, including for action-dispatch. No downstream caller change.

Runtime logs: offline.log records static ELF VA bytes, FDE extents and
R_X86_64_RELATIVE tuples (info, addend, file offset). The direct transfer
xref at 0x44aee4c enters [0x44ad9e0,0x44ae31f). JO at 0x44ada12 takes
[0x44ae2a5,0x44ae2d4). Arithmetic shift of the wrapped sum XOR MIN yields
MAX for positive overflow and MIN for negative. Re-adding leaves OF set,
so CMOVNO preserves the limit. EDI is zero and RSI points to 0x648ba50
(path l1/src/qtys/impl_ntl.rs, apparent line 70). The call via 0x64e4ea8
resolves to 0x4524e40, which on the shown path copies 20 bytes through RSI.
Normal return restores RCX and jumps to 0x44ada18 for clamping. Original
delta remains in R13. The parent packet covers the snapshot and later stores.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and Rust 1.95.0,
using the existing dependency-free Cargo.lock and default linker, run

```sh
d=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
python3 $d/verify.py
python3 research/work-items/RE-001-node115-vault-redistribution/verify.py
python3 $d/returning-total/replay.py
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
```

Test results: tests.log retains both static checks including instruction and
data corruptions and 6 passing tests per profile. Replay compiles only owned
Rust with rustc edition 2021 opt-level 0 and 3 in temporary storage. Each
matches the sibling Fraction oracle for 18,432 map updates including 2,736
overflow cases, checking exact bits, report count, cardinality and tails.
A wrapping-total mutation changes 940 existing-row expectations. Output
hashes cover the full ordered numeric streams. No captured execution.

## Results and limitations

The reporting callback abstracts the helper, including its lock and possible
non-return. Assumes ordinary IEEE rounding, valid maps and normal returns.
No compiled window, mask, ABI equivalence, whole-component gate or registration
claimed. Next recover the intervening amount lookup and diagnostic sequence.
