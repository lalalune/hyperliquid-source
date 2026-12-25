# RE-011 #3918 | Spot account selection in vault valuation

Component evm, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base and reference 93d4d00d4c941e6add9cab8a8baf2648b10a5b00.

## Reproduce

From repository root with cached dependencies on Linux x86-64

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-spot
bash "$q/replay.sh" >work/spot.log && diff -u "$q/offline.log" work/spot.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: Previously the caller supplied preselected balances. before.log records cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --test vault_spot on the base with the initial test (before explicit closure argument types). src/evm/src/address_reads/vault_spot.rs now selects by address.
Test results: The second entry supplies 99, jointly rounded with lending 201 to three. All 20 single-byte mutations give two in singleton and multi-entry views. A broken first tree reference errors only when selected.
Runtime logs: offline.log includes raw instructions, FDEs, relocations, tool versions, source hashes and dev/release tests. Only offline Rust ran.

ELF VAs, .text file offset VA minus 4096. At 0x44a94ad the map
is at +0x370 from the spot pointer. The call at 0x44a94ca
selects by 16+4 bytes at +0x58 and +0x68, also checked by
0x3ee6a54 and 0x3ee6a64 after the index bounds check. The
stride is 0x70. Zero or failed lookup returns null. The caller
selects 0x64fd958 on null and reads the collection at offset zero.

The shared initialization mechanism in ../vault-valuation/offline.log
calls through vtable +0x20 at 0x5c87e44. Here 0x44a973c selects
0x6476b20, whose slot resolves to 0x3c4c590. Its normal path calls
the cell's first word at 0x3c4c5b0 and copies back 80 bytes.
0x3d25c00 clears capacity and length, so the miss uses an empty
deque before continuing to lending at 0x44a95bf.

## Limits

Scan assumes unique keys and valid indexing. Native hash probing,
pointer resolution, initialization failures and compiled identity
remain open. No masks, registration or gate. Next resolve the
lending collection at slot 0x64e6498.
