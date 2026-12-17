# RE-010 #3925 lookup inputs to vault weight changes

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ced92c0aa2dce5839e9fed1404abf9e51eec2fcf.

## Evidence

Change types: non-ui

Proof of change: The previous weight model delegated both stores to a scalar
callback. Even src/vaults/src/amount.rs accepts held and presence as inputs.
src/node115-vault-weight-update/amount.rs now derives both from sorted
logical stores and conditionally invokes the third-store conversion.

Runtime logs: offline.log records ELF VAs [0x44a94eb,0x44a969b) in FDE
[0x44a9430,0x44a97af), called twice in the sibling amount-prepass packet.
NEG overflow selects the tree for the held store. Zero-key matches load
the word at node +0x60 (stride 24) or ring entry +8 (stride 32). The
third store tests membership only, keys at node +0x168 or ring stride 40.
Calls at 0x44a957d and 0x44a965d target existing foundation windows
0x45584b0 and 0x455b7b0. The third hit calls 0x3694920 and low bit one
suppresses its payload. No other third payload fields are inferred.

## Reproduce

From repository root with the versions in tests.log and offline.log,
default linker, unchanged lockfile and no extra dependencies, run

```sh
d=research/work-items/RE-001-node115-vault-weight-update
c=src/node115-vault-weight-update
PYTHONPATH=tools python3 -B $d/amount-stores/replay.py
cargo test --offline --locked --manifest-path $c/Cargo.toml
cargo test --offline --locked --release --manifest-path $c/Cargo.toml
python3 $d/verify.py
python3 $d/amount-prepass/replay.py
sha256sum -c $d/amount-stores/MANIFEST.sha256
```

Test results: 696/696 equal triples at rustc opt levels 0 and 3. The
vaults-amount-helper-115 static evaluator observes R13 at the third lookup,
the extra call and R15 before the addition (zero contribution on bypass).
It also rejects synthetic heap changes. Cases span empty and internal
trees, wrapped rings, zero misses, tags 0/1/254/255 and u64::MAX.
Two in-memory corruptions independently alter held and extra. tests.log
includes eight passing tests per profile and the prior ordered traces.

## Limits

Valid unique sorted keys only. Logical trees may differ in shape. Address
lookup results, conversion and initialization remain supplied boundaries.
No captured execution or new registry credit. A preliminary rustc -O
rlib object emitted a 291-byte search against 289 at 0x45584b0. No
normalization or compiled identity claimed. Next join the store decisions
with lazy fallback and overflow reporting in amount call order.
