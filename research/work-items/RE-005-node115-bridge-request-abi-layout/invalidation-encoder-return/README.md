# RE-005 #3917 Bridge invalidation encoder return and release order

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 24eb9cffa6c48e103b2eb25aa6e445ce92d5e0b6. Independent MIT Rust.

## Reproduce

From the repository root with assertions, Python 3.12 and Rust 1.95.0.
Default linker, offline Cargo and synthetic data. Only Rust probes and
tests execute natively. The RE-011 ABI harness interprets #115 statically.

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout
p=$d/invalidation-encoder-return
bash "$p/run.sh" >work/encoder-return.log
cmp "$p/offline.log" work/encoder-return.log
for x in token-storage unwind-cleanup native-array encoder-handoff; do
    bash "$d/invalidation-$x/run.sh" >"work/encoder-return-$x.log"
done
sha256sum -c "$p/MANIFEST.sha256"
~~~

## Evidence

Change types: non-ui
Test results: Two identical runs. Both opt 0 and 3 matched 24/24 traces and 11328/11328 output bytes. All four mutations detected.
Proof of change: src/node115-bridge-request-abi/src/invalidation.rs previously stopped at the encoder. with_encoder_input now preserves its result while releasing the owning tokens on normal return.
Runtime logs: [Offline comparison](offline.log) and [focused regressions](regression.txt).

Trace ELF VA 0x44e6c40 through slot 0x64e0140 into 0x169e350
and back to 0x44e6d03. At 0x44e6d1d observe three calls to
0x3d8fae0. Table 0x7bdfb4 sends tag 6 and nested tag 1 to
0x3d8fb08, tag 8 to 0x3d8fb47 and scalar tag 4 to 0x3d8fbd2.
The array recurses at 0x3d8fb6d. Across 282 token visits the order
is label, array, its payloads in forward order, scalar. The label
uses capacity. Payloads release 32 bytes each, followed by 40 bytes
per array element in one release for nonempty arrays. The last
release is 120 bytes at 0x44e6d31. RAX returns the original output
address. Full FDE bytes, call displacements and selected table rows
are in the log. Type names are inferred.

## Comparison and limits

For counts 0, 1, 2, 3, 7, 8, 17 and 32 vary spare capacity and scalar.
The Rust callback follows stored pointers and uses the existing tag 7
encoder. Compare the input clone release, encoder slice, subsequent
address/size pairs and complete encoded bytes without masks. Report
internal encoder frees and output vector headers separately. Mutate
the final size, array multiplier, byte capacity displacement and
outer loop count independently. Each changes the release trace.

The sibling replays passed 16 handoffs, 18 storage cases, 50 unwind
cases and 8504 ABI/guard bytes per build plus 21 tests per profile.
The previous handoff log differs only in the recorded source hash.
No exception path here, general token implementation, allocator
identity, compiled match, registration or gate claim. Next compare
the enclosing landing pads when conversion or encoding unwinds.
