# RE-001 #3906 · Unit-key collector and vector cleanup

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Do the two readers use the same unit-key constructor and row cleanup?
What distinguishes the constructor from the one at 0x4dbd600?

## Observations

The sequence reader at 0x3747480 calls 0x3cbfd70 and 0x3da63d0 at
0x374764a and 0x37476dc. The map reader at 0x37511f0 calls the
same pair at 0x3751351 and 0x375130f. The constructor itself
calls the vector destructor at 0x3cbfdf2. The reader attributions
come from RE-008-alt-vote-trackers and
RE-001-node115-foundation-l1-map-serde-visitors.

In [0x3cbfd70, 0x3cbfe78), lengths 0 and 1 go to ring shrink
0x456b4a0. Lengths 2 to 20 store the failure tag 0x8000000000000001
and drop the rows. From 21 up the code calls the sort at 0x3702550
via 0x64e8330 before taking the same failure path. The deallocation
arithmetic multiplies capacity by 40 on both exits.

In [0x3da63d0, 0x3da64e4) the normal and cleanup loops step by 40.
The map at row offset zero dispatches to 0x393eea0 for the tree
iterator or 0x458c7f0 for the deque. The capacity shift by six
on both deallocation paths gives a 64-byte inner row. The remaining
outer rows on the unwind edge go through 0x3d89910.

## Interpretation and comparison

The already licensed unit-key constructor in
[RE-001-node115-l1map-unit-rows](../RE-001-node115-l1map-unit-rows)
predicts that every second key is a duplicate. Rebuilding that
source gives 224/264 raw and 220/220 outside 11 fields. Its bytes
also qualify at 0x4dbd600. Four referents change at +0x4a, +0x83,
+0xbb and +0xf6, including the vector destructor. This is a second
target extent for one compiled body. The old constructor gets no
additional credit.

That build's vector drop spans 196 bytes. The independent
[src/main.rs](src/main.rs) models the 40-byte value as a map of
pairs of participant maps plus one word. Keeping the row drop and
tree iterator reachable and using LLVM inline threshold 300 yields
249/276 raw and 248/248 outside seven fields. Its own constructor
spans 257 bytes. Neither build matches both functions. The threshold
is a probe setting. Value names, trailing word, key representation
and exact original build settings remain uncertain.

[offline.log](offline.log) retains both passes, including the failed
lengths, hashes, direct and indirect targets, FDEs and LSDA. The
verifier compares CIE and FDE bytes outside the personality, CIE
pointer, code and LSDA references, and checks both LSDA tables.
It rejects a one-byte shift, an unmasked bit flip, a bit change
in each displacement and the otherwise valid drop at 0x5b4de30
substituted from the other constructor. The comparison covers the
recorded bindings. Recursive helper identity, vtables, linked data
and the final executable remain open.

## Reproduction

From the root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12 with assertions, Capstone 5, pyelftools and GNU c++filt.
Use two fresh output directories. The allocator driver for the first
build is the existing stand-in in RE-001-node115-l1map-composite-rows.
The second uses locked offline Cargo dependencies. Only the
post-ThinLTO objects are inspected.

```sh
p=research/work-items/RE-001-node115-foundation-unit-row-cleanup
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/unitrow28-$i"; done
python3 -B "$p/compare.py" work/unitrow28-{1,2} >work/unit-repeat28.log
cmp "$p/offline.log" work/unit-repeat28.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Register through census.py
--register and regenerate with make catalogue.
