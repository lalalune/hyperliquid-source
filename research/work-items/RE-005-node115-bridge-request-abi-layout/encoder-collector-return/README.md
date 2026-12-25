# RE-005 #3917 bridge encoder to owned return

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 8f0995c8838808e7c48e2f46137780d53a8dad55. Partial behavior.

## Reproduce

From repository root with assertions enabled, synthetic memory only.
Compiler, Python, dependency hashes and flags in run.sh and offline.log.
Default linker. Only rebuilt Rust executes natively.

~~~sh
a=research/work-items/RE-005-node115-bridge-request-abi-layout
p=$a/encoder-collector-return
bash $a/encoder-nested-sequences/run.sh >work/nested-return
cmp work/nested-return $a/encoder-nested-sequences/offline.log
bash $p/run.sh >work/returned
cmp work/returned $p/offline.log
sha256sum -c $p/MANIFEST.sha256
~~~

## Evidence

Change types: non-ui
Runtime logs: [FDE bytes, fixtures, vectors, release arguments and comparisons](offline.log)
Test results: 72/72 at opt 0 and 3, repeat identical. Both owned crates passed cargo +1.95.0 test --offline --locked in debug and release (21 ABI and 3 flatten). Base make doctor and verify passed. Catalogue-check failed on stale research/catalogue/components.json.
Proof of change: Previous nested replay stopped at ELF VA 0x169e44a.
Now compare through encoder return including empty input and four
producer-derived descriptor lists. Reuse sibling MIT probe framing and
RE-011 interpreter with synthetic allocation and libc hooks.

At 0x169e49d the encoder calls 0x169bf30 with two inactive fragments,
base, current, slot capacity and end at descriptor offsets 0,56,112,
120,128,136. Check end against initialized count times 32. Record both
(capacity,pointer,length) triples and free requests in synthetic addresses.
0x169c0b8 releases the old nonempty backing by slot capacity times 32.
The new byte vector survives subsequent cleanup. Empty returns (0,1,0).
The probe links words::encode with collect_remaining. Compare byte
capacity, length and entire payload without masks. Independently zeroing
the second load or store displacement at 0x169c088 or 0x169c092 breaks equality.

No allocator equivalence, failure paths, recursive cleanup proof, compiled
identity, helper relocation closure, new registration or full gate claim.
