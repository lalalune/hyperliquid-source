# RE-010 #3925 positive weight change amount calls

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 812744d38e646330bf01a36fb064e6b25d90a565.

## Evidence

Change types: non-ui

Proof of change: Before this increment the Rust map model required callers
to perform all prepass lookups themselves. In src/node115-vault-weight-update
the new WeightChange::prepare_with_lookups sequences the total diagnostic,
amount calls and child diagnostics before write_back. No caller migration.

Runtime logs: offline.log includes the complete static ELF VA interval
[0x44ada21,0x44add10) inside FDE [0x44ad9e0,0x44ae31f). See adjacent
returning-total for the transfer xref and total overflow branch. Signed JLE
bypasses all lookups. Otherwise R9 saved in RBP supplies RDI and owner+0x8c
supplies RSI to 0x44a9430, FDE [0x44a9430,0x44a97af). Only mode dword 2
with nonzero root and count visits child keys. The left descent uses +0xe8,
ascent reads parent at zero and edge index at +0xe4 against length +0xe6,
then +0xf0+8*index selects the next subtree. The key at +8+20*index is
copied in 16 and 4 byte parts for the same callee at 0x44adc67.

At 0x44adc72 JO selects sign extension of the wrapped sum XOR MIN and CMOVO.
The diagnostic uses EDI zero and a distinct RSI record, 0x648b9c0 relocated
to l1/src/qtys/mod.rs with apparent line 834. The shared slot 0x64e4ea8
resolves to 0x4524e40. Both back edges decrement the remaining count.
The join overwrites R12 and reloads the original inputs and total. Thus the
aggregate affects later diagnostics but never replaces the saved total.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7 and rustc/cargo
1.95.0, unchanged Cargo.lock, default linker and no new dependencies, run

```sh
d=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
python3 $d/amount-prepass/replay.py
python3 $d/verify.py
python3 $d/returning-total/replay.py
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
```

Test results: offline.log compares 11,250 ordered traces per rustc opt-level
0 and 3 (edition 2021, temporary builds). Digits identify synthetic keys
differing only in byte 19, owner first. T and C denote total and child
reports. All match an independent sign-bit OF and shift/XOR oracle. Wrapping
instead of saturating changes 603 traces. tests.log includes the parent
static corruption checks, 18,432 map comparisons per build and eight passing
tests per Cargo profile including absent root, empty children, mode 258,
nonpositive delta and a lookup changing the subsequent snapshot.

## Results and limitations

Only owned Rust executed. Assumes stable owner fields, valid ordered child
slice and returning callbacks. Native tree corruption, amount and diagnostic
internals, allocation and unwind remain open. No compiled window comparison,
mask, registration or acceptance gate claimed. Next bind the 0x44a9430
return and any observable state effects to the supplied amount callback.
