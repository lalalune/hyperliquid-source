# RE-005 #3917 bridge recursive normalization failure cleanup

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 9e3eb532a9336aa5ae4ce5e3a1157010decc95b1. Partial behavior of
src/node115-bridge-request-abi/src/lib.rs normalization::Token::layout.
New differential test only. No source change required.

## Reproduce

Run from root with assertions enabled. Tool and input hashes, exact flags
and compiler versions in run.sh and offline.log. Default linker. Only the
rebuilt Rust executes natively. MIT LSDA reader, input packing and probe
adapted from invalidation-normalizer-prefix, encoder-token-normalization
and encoder-layout-release respectively.

~~~sh
p=research/work-items/RE-005-node115-bridge-request-abi-layout/encoder-recursive-failure
bash $p/run.sh >work/first-failure
bash $p/run.sh >work/second-failure
cmp work/first-failure work/second-failure
cmp work/first-failure $p/offline.log
sha256sum -c $p/MANIFEST.sha256
~~~

## Evidence

Change types: non-ui
Runtime logs: [FDE ranges and bytes, tables, LSDA, traces and controls](offline.log).
Test results: identical repeats, 225/225 at both opt 0 and 3.
Proof of change: prior prefix comparison injected a failure before conversion
and stopped at one resume. This comparison follows the actual conversion
to the first diagnostic and joins up to four cleanup frames. It compares
Rust allocation order, released allocation IDs, sizes and first error together.

Original ELF VAs. Encoder 0x169e350 calls 0x169c190 at 0x169e371.
Start at its token callee 0x169dcc0. Groups reenter 0x169c190 via
0x169dd11 or 0x169ddac. Save the interpreted registers at each
0x169c216 and discard the snapshot on normal return. The token FDE
has no LSDA. At a diagnostic call via slot 0x64df520 substitute
a synthetic exception. Restore each outstanding call snapshot in
reverse order with that exception in RAX. LSDA 0x18d31c selects
0x169c28f. At 0x169c292 RBP supplies the initialized prefix length,
then 0x169c29a invokes 0x169c7c0. Check propagation through RDI
at every 0x169c2a2 before moving to the next snapshot.

Inputs give preorder tag, length, child count. Five failing leaves
exercise fixed and dynamic padding and length word overflow. Metadata
only, no oversized buffers. Vary three group tags, five prefix lengths
and depths 1, 2, 4. Each level has another failing sibling after the
selected child. History gives the diagnostic site and inside-out prefix
counts, checked against the input. Diagnostic addresses 0x6408d70,
0x6408d88 and 0x6408da0 map to the three Rust error names in that
order. Plus and minus give allocation and release ID/bytes. Replace
addresses by allocation order independently. No size or ordering masks.
Case 14 distinguishes halved release shift, missing recursive ownership
bits and redirected fixed padding diagnostic. Every unmodified case
balances each allocation exactly once.

## Limits

Modeled exception transfer between real landing pads. No claim about
runtime unwinding, panic payloads, allocation failure, native allocator
internals, compiled identity or whole ELF closure. No new registration
or gate. Next compare outer layout cleanup after aggregate size overflow.
