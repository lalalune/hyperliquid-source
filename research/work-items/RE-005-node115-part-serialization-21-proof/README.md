# RE-005 #3907 — node #115 sequence count and first call

Serialization worker part-serialization-21. Linux AMD64 ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base edeceb922d94bc10eb052b6140adf0cb7c84fe3a. Independent Rust, no reference source.

The crate has one Rust unit, src/lib.rs, and no Cargo dependencies. Its
ring_slices and sequence_input prepared records. Tests use the sibling
serialization-rmp-newtype-forward-115 packet's bodies.tsv and cases-sample.tsv.
That packet stubbed the inner collectors. This change follows all 29 sequence
calls to answer when a count can be sent directly to the header writer.

## Observations

offline.log gives the forwarder, call site, collector, stride and count test
for every pair. verify.py checks the 58 indexed ranges against the original
.eh_frame start and span fields and decodes each full range with Capstone x86-64.
It follows both paths through the collector prefix up to its first call,
tracking integer count data flow and ZF while ignoring stack saves and SIMD
record copies. It never loads target code for execution.

For example, 0x226b694 calls 0x22402e0. Tag 2 selects end minus start
for words (2,1) and (4,3). Each difference shifts right four and multiplies
by 0xaaaaaaaaaaaaaaab before addition. Other tags take word 8 directly.
The shift by 32 at 0x2240340 sets ZF retained across the copies. The
fallthrough calls 0x25e7c10 with the count in RDX. The taken edge at
0x224037f sets EDI to 128 before an indirect call via 0x64df480.
Across copies the tag comparison reads either four or eight bytes.
Only canonical tags 0, 1 and 2 are in scope. The 32-byte variant shifts
by five. The 104-byte variant shifts by three and multiplies by
0x4ec4ec4ec4ec4ec5. Arithmetic wraps at 64 bits.

## Interpretation and limits

The multipliers invert the odd stride factors 3 and 13 for exact spans.
SequenceInput::direct_header_len models the direct array header argument
as Some(count) and the inferred deferred buffer path as None. This is
MessagePack collector behavior in the assigned crate. It establishes no
private bincode wire rule. The caller supplies the matching ElementStride.
Invalid spans probe arithmetic only. No claim of reachable malformed
containers, full collector semantics, output bytes, allocator identity,
compiler identity, new registerable windows or gate completion. Next follow
element traversal and error propagation after the first call.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0. Five Rust tests passed including
the new split-ring and tree limit test. See tests.log. Exact replay from root
with the #115 FDE index present follows.

```sh
p=research/work-items/RE-005-node115-part-serialization-21-proof
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-rmp-ring-slices/Cargo.toml
python3 "$p/verify.py" >work/replay21.log
diff -u "$p/offline.log" work/replay21.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The prior API stopped at the record. The optimized Rust
library now agrees with the static first-call analysis on 1,450 recorded
inputs and 464 additional probes, including wrapping addresses, non-integral
spans and counts around 2^32. Of 1,914 cases, 422 took the deferred branch.
Changing the decoded shift immediate in a private byte copy from 32 to 33
and decoding again incorrectly sends 2^32 directly in all 29 cases.

Runtime logs: offline.log and tests.log from the commands above. No target
execution, normalization or byte-equivalence comparison.
