# RE-011 #3918 | Vault valuation from margin accounts

Component evm. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base and reference tree e4fa1f0b44211306a051deb458dbd9fb2fc749b5.

## Reproduce

From the repository root on Linux x86-64 with cached Cargo inputs

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-valuation
mkdir -p work
bash "$q/replay.sh" >work/valuation.log && diff -u "$q/offline.log" work/valuation.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: Base with only tests/vault_valuation.rs added failed cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --test vault_valuation (before.log). The new src/evm/src/address_reads/vault_valuation.rs derives the signed base from the selected account and adds spot and lending contributions through account_with_reserves.
Test results: Two dev and release tests including 20 single-byte address mismatches, absent oracle on miss, second entry hit, missing margin account with nonzero other balances and broken reserve reference. Both prior packet logs compared in full.
Runtime logs: offline.log records offline checks and instructions at ELF VAs (.text file offset VA minus 0x1000). Only reconstructed Rust ran.

The call at 0x44a945f selects a margin entry by 20 address bytes.
0x4716be0 handles zero and one directly. Its multi-entry candidate
comparison in 0x3ee6740 also uses +0x80 and +0x90 at stride 0x98.
The bounds check and scaling at 0x4716c84 return the entry start.
The model assumes a valid index and unique keys and scans entries
linearly. Native probing and hash computation remain outside scope.

The miss path selects 0x64fda80 after a conditional initialization.
0x44a96f6 passes vtable 0x648c498 in RCX to slot 0x64df9f0.
0x5c87d61 saves RCX and 0x5c87e44 calls through +0x20, relocated
at 0x648c4b8 to 0x44db370. On normal initialization 0x44db395
calls the first word of the supplied cell, relocated to 0x44e9f40.
This writes zero at +0x48 and clears the deque length at +0x18.
Thus a miss supplies four zero words. The same cell appears in
the adjacent margin-summary-output packet at 0x38e315c.

0x44a94a3 takes only word zero of the fold, saved at stack +0x10
and reloaded at 0x44a969e. The two-row fixture distinguishes lanes
(18, 7, 22, -4). Spot 99 and lending 201 add three to 18.
Changing the last key byte leaves just three.

## Limits

Valid resolved positions and price rows required. Lazy initialization
side effects, diagnostics, snapshot pointer resolution and native index
identity remain open. No compiled comparison, masks, registration or gate
requested. Next trace spot balance lookup and its fallback at 0x4716cc0.
