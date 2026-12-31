# Consensus summary row collection on node #115

RE-008, issue #3926. Linux x86-64,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Open comparison.** The node's full FDE at 0x5ba6950..0x5ba6e47 spans
1,271 bytes. The independent Rust symbol spans 1,270. This packet records
an extent mismatch. It does not pad, truncate, mask branch differences,
register subranges, or claim byte or gate credit.

The [TC projection](../RE-008-node115-tc-projection/) and
[concise messages](../RE-008-node115-concise-messages/) identified the
collector but left its body open. The new [probe](probe.rs) isolates the
ordered projection. It needs only the previous map definition and the
[allocator declarations](../RE-010-i3924-ad23-liquidate-handlers/allocator.rs).
The first word in the value is modeled as the attested round. The other
nine words are opaque. The test inputs are synthetic. No message protocol
or cryptographic code is included.

## Target observations

Both callers invoke this collector and then the same map builder at
0x4dbffc0. The following addresses point to call opcodes.

| Caller | Collection | Construction |
| --- | --- | --- |
| TC summary 0x4e2a3c0 | 0x4e2a4ac | 0x4e2a4b7 |
| Block summary 0x4e2bbb0 | 0x4e2bf91 | 0x4e2bfa3 |

The ring step advances 104 bytes and obtains the value at +24. The tree
uses keys at +0x378, the parent link at +0x370 and a count at +0x456.
In the hot copy the output index is shifted by five for a 32-byte row.
The projection copies 16 plus 4 address bytes and places the round at
+24. These layout observations support a partial type model. They do
not identify the opaque fields.

## Where the builds agree and diverge

[records.json](records.json) pairs eleven operations by role, including
the first tree step, allocation, reserve, both navigation panic sites
and destruction. The offsets belong to each function separately.
The compiler fields are checked for symbol fragments, original zero
placeholders, kinds and addends. Node destinations are measured inputs.

* In the first 130 bytes, after binding the tree call, the differences
  are exactly +68 and +113. These are branch operands, not relocations.
  The two jumps land 105 and 123 bytes before the end in both builds.
* Register choices differ at +130. At +148 the target loads a full word
  into RBX and compares it with 2. The model compares a dword in memory.
  At +340 the model reloads the iterator tag after allocation. The node
  reuses RBX at +368. The divergence is larger than the length difference.
* The last 85 bytes agree after binding the seven compiler fields in
  that sequence at the corresponding node sites. The two panic locations
  point to alloc/src/collections/btree/navigate.rs at 534:47 and 161:36.
  The three protected exception ranges have widths 22, 13 and 13 in
  both functions, but starts and landing pads differ. The unwind records
  are unequal.

## Reproduction

From the repository root, with the pinned artifact as data and Rust 1.95.0
with the x86_64-unknown-linux-gnu target installed

```sh
p=research/work-items/RE-008-i3926-round-collector
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild --test-model
python3 -B -m unittest discover -s tests -p test_consensus_round_collector_115.py
```

The rebuild extracts the full SpecFromIter function and changes the
input stride from 104 to 96 as a control. That variant has 1,274 bytes.
The host tests cover empty, singleton, wrapped deque, multi-level tree,
key and round changes. Only the independent test program runs. The
allocator is excluded from test builds. Nothing executes the capture.
