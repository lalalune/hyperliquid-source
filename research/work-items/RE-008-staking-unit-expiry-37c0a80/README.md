# RE-008 #3928 · Unit-key pending vote expiry

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 612bf135a3. All addresses are ELF VAs and ends are exclusive.
Static analysis only. The new window is the second scan previously open in
[the vote expiry packet](../RE-008-staking-vote-expiry-4230410/).

## Evidence and ownership

The expiry collector calls 0x4230410 at 0x3d6eaa3 and 0x3d3bb60 at
0x3d6ed05. Both check 0x37c2600 first (calls 0x423069a and 0x3d3bb77).
Their second calls at 0x42306c0 and 0x3d3bba5 enter
[0x37c0a80,0x37c0be6), FDE 0xe07cbc, CIE 0xca6ed8, no LSDA.
The two Rust call sites also agree on both scan symbols in order.
Each scan compiles to 358 bytes. The second alone matches this body.
First-party staking follows the signer sibling's classification because
map traversal and the timestamp predicate are inlined together.

- Tag 2 at 0x37c0aa3 selects a ring. 0x37c0aca advances by 12,
  0x37c0af0 rotates to the second span and 0x37c0b13 advances again.
  0x37c0ba3 calls 0x37cd3f0 on the tree path.
- A signed greater-than at 0x37c0ac3 rejects a later day. For equal
  days, 0x37c0b25 and 0x37c0b2f use unsigned below-or-equal on words
  +8 and +4. Equality at +4 selects the +8 test at 0x37c0b33.
  0x37c0b50 and 0x37c0bb0 repeat the ordering on the other path.
  Result one signals an early exit. Exhaustion gives zero.
- The 12-byte stride and comparison are consistent with the second
  map carrying unit keys and signed date, unsigned seconds and fractions.
  These are inferred roles. An equal timestamp permits expiry. A later
  one blocks it even when all signer votes have expired.

## Rebuild and limits

bridge.rs and probe.rs adapt the repository's MIT vote-expiry and
signer-rows probes. Rust sysroot components retain their own licenses.
A by-value capture and select_unpredictable for the equal-day comparison
give the observed branch and conditional move. Neither choice identifies
the original syntax. A borrowed threshold gives 342 bytes, the earlier
derived comparison gives 333. Neither alternative earns a window.

356 of 358 bytes compare equal raw. The sole compiler PLT32 field at
offset 292 uses S+A-P with A=-4 and S=0x37cd3f0, the BTreeMap iterator
next edge. The placed bytes agree throughout. The only equal-length
FDE matching outside this field is the registered address. CFI instruction
streams agree after accounting for four padding nops. The verifier rejects
a one-byte shift of the destination, each single-byte mutation and both
one-byte extent changes. No other masking or peer credit.

| Same-build gap | Rust bytes | Target bytes |
| --- | ---: | ---: |
| First predicate 0x4230410 | 774 | 730 |
| Chained scan 0x3d3bb60 | 97 | 80 |
| Signer scan 0x37c2600 | 358 | 342 |
| Tree step 0x37cd3f0 | 501 | 316 |
| Collector 0x3d6e9d0 | 1603 | 1021 |

These discrepancies are retained in census.json. Separate comparisons
of the two callers and signer in earlier packets remain independent.
Next isolate how the two closures capture the threshold in the caller.
No claim of transitive helper, allocator, data, vtable, unwind address,
whole-ELF or component identity. All gates unchanged.

## Reproduce

From repository root, Python 3.12.3 and pyelftools 0.33. The verifier
uses the reward-rows ELF reader and repeats both rustc 1.95.0 builds
with edition 2024, opt-level 3, checked overflow, downstream PIC ThinLTO,
16 units, import limit 100 and two LLVM threads. See census.json for
full argv. Object builds disable linking. Only the separately authored
system-allocator boundary harness executes. It checks 756 expiry cases
including absent and mixed votes, signed extremes, unsigned limits and
equality on ring and tree, plus 63 wrapped cases with short-circuit
positions on both spans. Use --write to regenerate bodies.bin and census.json.

```sh
p=research/work-items/RE-008-staking-unit-expiry-37c0a80
python3 -B "$p/census.py" > work/unit-expiry.log
cmp "$p/offline.log" work/unit-expiry.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x37c0a80 --stop-address=0x37c0be6 artifacts/node/115/hl-node
make verify catalogue-check
```
