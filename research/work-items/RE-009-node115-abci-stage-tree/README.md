# RE-009 #3923 · Which value reaches the staking call from a tree-backed history?

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7829635500. Static ELF VAs. This covers the alternative to the
[ring search](../RE-008-node115-staking-ring-input-provenance/README.md)
before the [signer debit](../RE-009-node115-abci-signer-debit/README.md).

## Observations

In the worker [0x22ed900, 0x22ee14d), state +0x80 must equal 1
for a lookup. RCX receives state +0x88. First word 0x8000000000000000
at +0x590 selects the tree. Its root is at +0x598 and height at +0x5a0.
A null root clears r8d. A non-null root also starts with r8d clear.

At 0x22ed970 the u16 at node +186 gives the key count. For zero-based
index i, RSI starts the comparison at i−1 and RDI at −88−8i. The sum
of eight times the count and RDI reaches −88 on exhaustion. Otherwise
0x22ed99a compares the selector with node +8+8i. SETA followed by SBB
yields 1 for greater, 0 for equal and 255 for less in unsigned order.
The loop subtracts eight from RDI and increments RSI before branching.

* Equality reaches 0x22eda26. Subtracting RDI selects **node +96+8i**.
  The worker loads the u64 into R9 and sets r8d to 1.
* Less selects edge i. Exhaustion selects edge count. Subtracting one
  from height with borrow exits a leaf via 0x22edfe8 with r8d still
  zero. Otherwise node +192+8×edge provides the next pointer.
* Both paths feed the call at 0x22eda47 via 0x64e4f40, whose relative
  relocation resolves to 0x3c3f780. No payload is asserted when r8d is zero.

Thus an interior equality terminates the search too. There is no
predecessor substitution on a miss. The state field names and the
interpretation as optional u64 over a hybrid BTreeMap are inferred.

## Implementation and limits

[tree.rs](tree.rs) uses Rust's BTreeMap lookup. The ring search,
staking operation and continuation remain external. The probe's NEG/JNO
selects the signed minimum using overflow. The worker compares against
the same constant. [compiled.json](compiled.json) includes the whole
object function, fields, raw target loop, entry and exit checks and
decoded comparison. Two builds agree. The selected 25 instructions in
[0x22ed970, 0x22ed9d6) and object [0x60, 0xc2) agree after mapping
object scratch registers r8/r9/r10 to r9/r10/r11 including their
subregisters and resolving branches to instruction indices or checked
hit/miss exits. The object clears r8d on miss. The target reserves it
through the loop. There are no relocation fields inside the loop.

This is an instruction comparison only. The target loop is 102 bytes,
the compiled loop 98. The miss branch has a different reach. Across
one whole worker comparison the 344-byte probe is unmatched against
2,125 bytes. Zero raw-equal or relocation-qualified functions, no
registration or gate change. The worker's remaining body, caller-side
exception metadata, other data and call closure remain open.

The signed-key build emits SETG and is 347 bytes. Low-bit changes at
101 of 102 target positions fail the structural check. Capstone renders
the change at +30 from 0f1f00 to 0f1e00 identically as a NOP with the
same operand. The digest and raw loop still distinguish those bytes.
510 algebra checks compare the observed offset arithmetic to lower
bound on sorted synthetic nodes of size 0 through 11, including high-bit
keys, endpoints and three heights. These checks assume legal nodes.
No captured instructions or probes run. Next place the selector in
the complete worker with both returned maps and the height branch.

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7 and
rustc 1.95.0. [offline.log](offline.log) records the commands and
results. Initial capture added --write.

```sh
D=research/work-items/RE-009-node115-abci-stage-tree
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/verify.py" --target artifacts/node/115/hl-node >work/replay25c.log
cmp "$D/offline.log" work/replay25c.log
make verify catalogue-check
```
