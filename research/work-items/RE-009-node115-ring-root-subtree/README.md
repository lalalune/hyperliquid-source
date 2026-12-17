# Materialize the qword-ring subtree in the slot-1 row visitor

RE-009 / HL115-034. Target is the Linux x86-64 #115 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are linked virtual addresses. Implementation base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The [row-value visitor](../RE-009-node115-root-slot1-row-value-tree/README.md) identifies the ring at value offset zero. The [ring projection](../RE-009-node115-root-slot1-row-value-ring/README.md) determines the two physical ranges and each qword descriptor. The [repeated qword writer](../RE-009-node115-root-qword-multiwrite-reference/README.md) establishes how repeated visits to a single fresh leaf accumulate through its 32 KiB buffer. This change resolves which words go into which fresh leaf, which child survives an empty ring, and the resulting bytes consumed by the existing reduction encoder.

0x450e0e0 creates two uninitialized children, 24 bytes apart. At 0x450ecb7 the ring visitor puts its **element descriptors first**, and puts a single descriptor for the saved count second, including on the zero-count path. The dispatcher at 0x41ae280 passes the same first destination to every first-list element. It initializes that destination only when a pair exists. Its second loop writes to the adjacent independent child. The count and element constructors resolve to 0x14196d0 and their writers to 0x14199b0. On normal writes each raw qword enters one unkeyed BLAKE3 stream in little-endian order. The reducer at 0x141a3cf skips an uninitialized slot while preserving its positional index. Thus an empty ring keeps only index 1 containing the hash of eight zero bytes. A nonempty ring adds a single leaf at index 0 containing the hash of all active words in logical order. It does not produce one leaf per element.

The Rust entry accepts a physical slice, start and count. The source normalizes start by subtracting capacity at most once on the nonempty branch. A disjoint tail/head traversal preserves wrapped order. Out-of-range nonempty spans are rejected at this host boundary. Empty rings skip dereferencing the source and ignore start. The API returns the existing reduction type so callers can encode or compare the whole subtree using the existing ABI-independent encoder.

## Reproduce offline

Use Capstone 5.0.7 in x86-64 Intel mode, Python MessagePack 1.1.2 and python-blake3 1.0.8. Run from repository root:

```sh
python3 -B research/work-items/RE-009-node115-ring-root-subtree/verify.py
python3 -B research/work-items/RE-009-node115-ring-root-subtree/reference.py
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test qword_ring_root
```

[Captured output](offline-log.txt) covers empty rings, wrapped and unwrapped ranges, normalized duplicate physical layouts, and 4,095/4,096/4,097-word rings crossing the native flush boundary. Python constructs all eight expected complete MessagePack byte images using modular indexing and independent hash and serialization libraries. Additional controls distinguish altered unused backing from altered element order. This is the inner qword ring subtree on the valid fresh, normally returning visitor path. An authentic row fixture would allow comparison with an independently exported checkpoint. Its sibling tree, the other root slots, native failures and full checkpoint validation are outside the measured result.
