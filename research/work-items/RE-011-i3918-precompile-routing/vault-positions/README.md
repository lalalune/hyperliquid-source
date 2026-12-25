# RE-011 #3918 | Position header in HyperEVM vault reads

Component evm, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 7437a9d5b561b0bd822e3c3a51639c38c1de95c4.
Independent Rust in src/evm/src/address_reads/vault_lending.rs.

## Reproduce

From the repository root on Linux x86-64 with cached dependencies

~~~sh
p=research/work-items/RE-011-i3918-precompile-routing/vault-positions
bash "$p/replay.sh" >work/positions.log && diff -u "$p/offline.log" work/positions.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Test results: offline.log includes versions, input hashes, dev and release results for four integration suites. Nine tests per profile. Only reconstructed Rust executed.
Proof of change: before.log records cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --test vault_positions with the new test alone. The previous caller needed an arbitrary resolver. The new entry reads the selected header against offline allocations.
Runtime logs: offline.log includes original bytes, FDE ranges, zero key and relocation. The prior vault-lending replay matched its archived log on the base.

ELF VAs (.text file offset VA minus 4096). The return from the call via
0x64e6498 is compared with 1<<63 at 0x44a95e3. Tree root and height
are +8 and +16. The zero lookup checks count +0x1c2 and first key
+0x168 before following +0x1c8. Otherwise 0x44a965d searches for
the zero at 0x459348. The complete helper 0x455b7b0 reads length
+24 before storage and splits on capacity minus head. On hit the
same header is passed to 0x3694920 at 0x44a9687. At 0x3694ad4
the index is bounded, added to head and wrapped once. Pointer +8
selects the allocation with 40-byte stride and 8-byte key prefix.
Side zero selects value +24, hence deque +32 or tree +24.

## Interpretation and limits

For sorted unique unsigned keys only the logical front can be zero.
The adapter copies just this candidate, retaining existing tree descent.
Synthetic fixtures exercise 650 capacity/head/length combinations,
78 single-row misses, tree root and height changes, absent and short
allocations, impossible lengths and overflow. A unit index and scaled
100 times (head + 1) expose a wrong physical row after division by 100.
Storage IDs stand for pointers. Bounds errors are local diagnostics.
No native execution, compiled byte comparison, masks, registry or gate
claim. Next resolve the reserve and user headers in the common parent.
