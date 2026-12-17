# RE-010 #3920 · HIP-3 resume removal through tracking

Component dex-registry, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 4e5ce2aae514def2a5b50baedaea14d2ee8741c7. The
[resume layout build](../resume-layout/) produced a 583-byte helper.
Can its actual Rust set operation generate the two removal paths?

## Evidence

At repository root with cached [Wave 12 dependencies](../../RE-002-node115-collections-monomorph-census/licenses.json)
and fresh work directories run

```sh
p=research/work-items/RE-010-node115-exchange-halt/resume-tracking
for i in A B; do
  python3 "$p/replay.py" resume-$i > work/resume-$i.log &&
    cmp "$p/offline.log" work/resume-$i.log || exit 1
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Log](offline.log) records versions, source hashes, complete compiler
and placed bytes, decoded linked VA operands, exclusive readelf FDE bounds
and target hashes. Both builds agreed. Only the new Rust harness executes.
Replay uses the unchanged check_4c8 prefix of
src/node115-hip3-disabled-record/comparison/resume.rs with resume_remove.rs,
the Wave 12 locked workspace manifests, ThinLTO, optimized checked arithmetic,
tikv-jemallocator 0.6.0 and explicit 16 codegen units for the library.
Without explicit partitioning the exploratory ThinLTO wrapper was 580 bytes.
Here the Rust wrapper tail transfers to a separate map removal. Target
callers go directly to removal. This does not link the wrapper into them.

## Results and limitations

The three caller instructions select two complete alloc remove sections.
0x2bee530 reaches 0x243fb20 then 0x1d5e4a0. Both 0x54c9810 and
0x54c9950 reach 0x51d6a30 then 0x4d2fe70. The same compiled tracking
symbol called by removal names one leaf twice, at fields +211 and +376.
The destinations are respectively 0x1d4c230 and 0x4d1ba20.
Both removal copies move from 245 to 273 equal positions and both tracking
copies from 477 to 485. All four full functions agree after 18 observed
relocations (S - P - 4, no masks), none before. Flipping one bit per field
failed all 18 comparisons. A 4096-key drain checked hit and repeated miss
through root contraction in both source builds. Target execution excluded.

The observed bindings are conditional, including panic data and GOT slots.
No claims of independent address prediction, original key type, compiler
profile uniqueness or combined executable identity. Keep the existing
rust-alloc IDs node115-coll-w12-{243fb20,51d6a30} and
node115-w4-thinlto-rust-alloc-{1d5e4a0,4d2fe70}. No added ranges or gate.
Next compare the two 1539-byte leaf bodies including balancing calls.
