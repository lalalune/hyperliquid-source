# RE-011 #3918 HyperEVM 0x0808 exclusion path

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 0ab076917e40e223826376daaf79b4df8e6b8a5b. Component evm.

## Reproduce

From the packet commit on Linux x86-64 with logged tools and src/evm/Cargo.lock

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-exclusion-tree
bash "$q/replay.sh" >/tmp/tree.log && diff -u "$q/offline.log" /tmp/tree.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: Both spot_snapshot cases passed in debug and release. Initial null-root fixture omitted the token bytes and returned None. Moving the token inside the retained slice fixed the fixture.
Proof of change: src/evm/src/precompiles.rs previously required an external set. SpotSnapshot::pricing_route now drives snapshot_price directly, changing paired 27 to local 50 on equality in src/evm/tests/spot_snapshot.rs.
Runtime logs: offline.log records tool versions, .eh_frame FDE, caller relocation and selected ELF VA instructions with bytes, plus offline Rust tests. No target execution.

0x38e387a reaches 0x3c11570 through 0x64e4e90. The unsigned
spot limit at state+32 guards the first word of a 32-byte record via
state+24. A null root at +0x210 skips to 0x3c11610. Otherwise
+0x218 counts descents. At 0x3c115b5 the count is u16 at +0x62.
The initial index -1 makes the first compared key +8. SETA then
SBB gives 1 for unsigned greater, 0 on equality (local at 0x3c1184d)
and 255 for less. Exhaustion uses edge count, less uses current
index. SUB with borrow terminates at a leaf before the +0x68 edge load.
The local and paired continuations are covered by ../spot-paired-price.

Inference assumes sorted valid trees. The independent set oracle checks
216/216 queries per build including all 11 separators, 12 edges and
wrapping neighbors. Adapter guards reject unavailable bytes, mismatched
tokens, impossible height and counts overlapping metadata. No whole-tree
validation or native panic equivalence. Books and pair maps remain inputs.
No compiled comparison, masks, registration or gate. Next decode token
membership vectors passed to 0x469f430.
