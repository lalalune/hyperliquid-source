# RE-001 #3906 foundation — do the matched collector paths coexist?

Node #115 Linux x86-64 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 7a5fac9eb2b5598282d8b3f1558fd63c1f85fae4.

## Evidence

Change types: non-ui

Proof of change: collector-linked used a 3593-byte build helper with a
direct storage split. collector-build tested sort and compaction separately
with a 366-byte borrowed builder. This executable connects the by-value
producer through the actual Hits iterator and Rows::from_projected to an
observing consumer. Its 378-byte builder is still unmatched against the
354-byte FDE at ELF VA 0x4d55b50. The local input moves, stack layout,
indirect compact call and storage branch order differ. No aligned score.

The producer calls the builder then transfers the result to the consumer.
The builder calls the matched loop and insertion bodies directly, as at
0x4d55b90 and 0x4d55c5d. The loop's three iterator calls share one
destination and both hit calls share another. Following its reserve call
also reaches the matched finish_grow. The fixture uses the nested
SpecFromIter specialization here. Its entire object body agrees with
the outer specialization in collector-hits after placement. This leaves
the exact monomorphization name ambiguous. See offline.log for the linked
PCs, builder bytes and relocation tables, and collector-linked,
collector-hits, collector-build and collector-growth for the original
target disassembly and placement evidence.

Runtime logs: check.py reads the pinned FDEs and target bytes anew,
follows relocations to select each object body, checks linked bytes
outside relocation fields and resolves internal E8 calls to symbols.
It rejects each redirected internal call, each single-byte change to
the five placed bodies and all twenty changed placement fields. No masks
in the target comparisons. records.json indexes decoded compiler.hex.
The producer matches 133 raw and 141 placed, the loop 522 and 558,
insertion 253 and 257, reserve 132 and 142, finish 221 and 233.
These are overlapping prior candidates. Keep each once. No new gate.

## Reproduce

Test results: Two separate rustc ThinLTO builds using collector-growth's
locked offline dependencies agree. Each passes eleven normal batches
and a late assertion. Synthetic reversed duplicate requests and misses
exercise both sides of the insertion, growth and storage thresholds.
The queue capacity equals hit count through 64. The tree contains all
hits above 64. Every key and value bit pattern is checked, including
positive zero for a negative zero denominator. A negative denominator
after one hit leaves the previous 127-row result in place.

The owner prefix is a test sink, with the tracker at +0x148. Its stamp
is synthetic. No writer, timestamp, panic payload, unwind equivalence,
indirect helper identity or captured execution claim. Next isolate
the compact call and cleanup register lifetime in the builder.

From repository root with the versions and commands in offline.log run

```sh
d=research/work-items/RE-008-node115-latency-ema-projection/collector-handoff
rustfmt --edition 2021 --check "$d/handoff.rs"
python3 -B "$d/check.py" | diff - "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
