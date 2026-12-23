# RE-011 #3918 · Signed account contribution to vault equity

Component evm. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At 7f6272f28c70bc3d3b8df1fc1a16a2c148adefba follower_equity
requires a caller to value each account independently.

## Reproduce

Run from repo root with cached dependencies and tools in offline.log

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-account
bash "$q/replay.sh" >work/account.log && diff -u "$q/offline.log" work/account.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads/vault_account.rs supplies the two zero-key selections and account arithmetic for the callback at both 0x44ab164 and 0x44ab363.
Test results: src/evm/tests/vault_account.rs and eight related suites passed 18 tests per profile. Both probe builds passed 10800 valuations and rejected a one-unit corruption.
Runtime logs: offline.log includes static raw bytes, FDEs, GOT and offline Rust results. No captured execution.

ELF VA [0x44a9430,0x44a97af), file offset VA minus 4096. The
first word returned via the out pointer at 0x44a949d is retained.
The next two maps use unsigned zero (rodata 0x459348 for deque
searches 0x45584b0 and 0x455b7b0). For sorted unique keys this
reduces to checking the first logical entry or following left edges.
The first tree tests node+8, count +0x16a, children +0x170.
At 0x44a9545 rdi has already decreased by 24 on first equality.
Subtracting it then adding 0x48 loads node+0x60. Deque equivalent
is +8 in a 32-byte row. Miss contributes zero. The second tree tests
+0x168, count +0x1c2, children +0x1c8. Its deque stride is 40.
Only presence calls 0x3694920. Bit zero set discards the quote.

## Implementation and comparison

0x44a969b saturates unsigned addition on carry via 0x44a978d.
vectors.py decodes the shifts and multiplier directly. For y=x>>2,
25 times the multiplier exceeds 2^66 by 11. Since y is below 2^62,
the error in y/25 is below 1/25, insufficient to change the floor.
Rust divides by 100 before signed saturating addition. The oracle
uses the sign-bit overflow test for 0x44a96c4 and the upper bound
at 0x44a977a. Cases cover 800 boundary combinations and 10000
seeded tuples. Tests distinguish both layouts, truncated edges,
null root, high-bit keys, wrapped storage and follower integration.

## Results and limitations

Semantic evidence only, no masks or identity claim. Existing vaults
record node115-i3925-b3-vaults-44a9430 covers the FDE. No new
registration or gate. Names for account fields are inferred. Assumes
valid sorted snapshots, resolved collections and returning diagnostics.
Global initialization, address resolution, overflow notifications,
the base result at 0x3beb980 and quote internals remain external.
Next resolve quote selection and rounding at 0x3694920.
