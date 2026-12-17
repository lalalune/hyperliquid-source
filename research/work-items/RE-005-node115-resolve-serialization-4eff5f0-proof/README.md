# RE-005 #3907 · ClientBlockWireOrTx decoder on node #115

Linux x86-64 artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One serialization candidate for coordinator review, the entire 854-byte
[0x4eff5f0, 0x4eff946) caller. Only this packet changes.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64, packet tested on base
`9ec5f780ecdb112366fdb99e1096568d990782c7`, rustc 1.95.0.
Initial make doctor and make verify passed on
`9bb25687dd3dbc774a2d3ac010f348e82793d54c` before checkout synchronization.
Reproduce from repository root with the #115 FDE index present.

```sh
p=research/work-items/RE-005-node115-resolve-serialization-4eff5f0-proof
python3 "$p/verify.py"
python3 research/work-items/RE-005-node115-serialization-codec-wave6/rebuild.py --check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [offline.log](offline.log) records the static checks. No target execution.

Proof of change: prior replay-envelope and RE-017 replay-payload-pair identified
the dispatch. [caller.json](caller.json) adds an unplaced Rust compiler body,
both hashes and exact ELF relocation records. The replay rebuilds from source,
compares 775/854 raw bytes equal, verifies all 770 fixed bytes and checks
all 21 four-byte fields by destination, instruction class, addend and type.
No bytes are patched. A bit flip at each of 854 positions and truncating the
last byte all fail the same comparison. FDE 0x130928c gives the bounds.
The compiler CFI program matches excluding address references, and all 60
bytes of the LSDA match at 0x380de4. Traversal visits 199 instructions
including five exception edges. Parent 0x4e49490 calls at 0x4e49570,
0x4e495f8 and 0x4e49767 with separate reader and result addresses.

## Observed ownership

The discriminant reader 0x5821150 has the compact 0xfb cutoff. Values above
one select error 5 with the 19-byte name and range at 0x919611 and 0x451270.
One uses the same byte callback 0x5b56950 and vector reader 0x5824b60 as
the attachment pair decoder 0x4e04e90. This specialization reads length
through 0x5821250 and uses memcpy. The caller allocates 40 bytes, writes
counts 1/1, stores the vector and returns null followed by this owner.

Zero calls 0x4fb7760. The negation at 0x4eff6eb sets overflow only for
the minimum signed word. The ordinary success edge at 0x4eff724 copies
the 0x330 tail and reconstructs the first 40 bytes of the 0x358 block
behind two counts, then allocates and copies 0x368 bytes. The sentinel
edge tests the embedded tag at +8. Tag 18 would forward the +16 word
directly. No evidence establishes that this synthetic success is emitted
by the child. Wave 6 models its result as Result<BlockWire, DecodeError>.
The caller's extra test is reproduced by the intermediate Arc result.

At 0x4eff82f decoder 0x4e052f0 supplies the second word. Its diagnostic
at 0x9174b5 names Option<Arc<Vec<(ConsensusTxHash, Tx)>>>. Its vector
reader 0x5824840 uses stride 40. The pair stores 32 hash bytes and a
pointer at +32. Success returns tag 18, block owner and optional owner.
Attachment error and unwind decrement the block count. GOT 0x64e4f98
resolves to 0x5a8d7c0, which releases the inner fields and weak count
and uses size 0x368. Allocation unwind instead calls 0x5a50110 directly.
The selected Rust destructor matches its 70 fixed bytes and six destinations.
Both paths use the same child destructors at 0x5a4fc50 and 0x5a59df0.

## Interpretation and limits

The nested ClientBlockWire structure, newtype erasure and crate boundaries
are inferred. build.sh reuses the MIT Wave 6 harness, adapting the allocator
import to _rjem_malloc, and uses a separate block library with an Arc
release consumer. Function address roots retain generic instances. Direct
fields gave 827 bytes, nested fields in one binary gave 852 with direct
slow calls, and a library trial gave 857. The split four-CGU build with
40-byte pairs reproduces the full caller. Its BlockWire child is 1,015
bytes versus 1,014. The separate Wave 6 check verifies that child's earlier
1,014-byte reconstruction. No additional helper credit is requested.

The address map uses prior #115 replay and Wave 6 identifications, literal
content, FDEs, sibling references and ELF GOT/PLT records. These are
target-specific bindings, not a recovered linker layout. The generic
decoder and allocator harnesses model call boundaries and include stubs.
The packet establishes caller code generation, not transitive implementation
equivalence, successful runtime decoding or a whole-module gate.
