# RE-011 #3918 · Vault follower equity at 0x0802

Component evm, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b49f4f81363ce5f0f12a6ecd724c6bfcd8b5c1cb passed the entire
first output word through a caller callback.

## Reproduce

From repo root using cached Cargo dependencies and versions in offline.log

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-amount
bash "$q/replay.sh" >work/amount.log && diff -u "$q/offline.log" work/amount.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads/vault_amount.rs implements the amount callback using the shared vault_lockup user selection and an ordered fold of individual signed account valuations.
Test results: src/evm/tests/vault_amount.rs plus seven adjacent suites passed 16 tests per profile. Two rustc builds each passed 10330 product conversions and rejected a corrupted first result.
Runtime logs: offline.log records raw static instructions and independent Rust execution only.

ELF VAs, text offset VA minus 4096. Caller 0x38e0c10 resolves through
0x64e5070 to FDE [0x44ab020,0x44ab49b). As in sibling vault-lockup,
payload+80 selects the user tree or deque. A miss jumps to zero at
0x44ab13f. Hits read binary64 at value+0. At 0x44ab164 the first
0x44a9430 argument is saved context, the second points to payload+140.
Only tag 2 with nonzero root and length visits additional addresses
(root, height, length at +8,+16,+24). Descent at +0xe8, parent ascent
via +0 and +0xe4, and right descent at +0xf0+8*i give in-order traversal.
Count is u16 at +0xe6. Each 20-byte key at +8+20*i reaches 0x44ab363.
Overflow at 0x44ab36e saturates signed addition before continuing.

## Implementation and comparison

Rust tracks the path explicitly on valid snapshots. Missing edges,
truncation and cycles yield local diagnostics. The test visits left,
parent and right after the primary account and checks both encoded words
after positive overflow, cancellation and fractional truncation.
The oracle reads binary64 thresholds from the target and models branches
at 0x44ab3e7..0x44ab46e including nonfinite zero, signed conversion
overflow and negative rejection. Rust uses saturating casts. Cases include
subnormals, both infinities, NaN, i64 boundaries and seeded bit patterns.

## Results and limitations

Semantic comparison only. No normalization, compiled identity or gate
requested. Existing vaults record node115-i3925-b4-vaults-44ab020
covers this FDE. Valid native links and returning overflow notifications
assumed. No notification side effects or native panic reproduction.
Next resolve the signed valuation at 0x44a9430 including key zero.
