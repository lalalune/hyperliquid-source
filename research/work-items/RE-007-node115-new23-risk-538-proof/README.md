# RE-007 #3916 · Empty ReferenceOracle guard map in the two inline Oracle paths

Linux AMD64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db plus this change. Static inspection only.
The risk catalogue registers both Oracle parents. RE-001-p15-reference-oracle-writers
identified this omission rule on four other bodies and explicitly left these two out.
The seed catalogue is empty.

## Replay from repository root

    p=research/work-items/RE-007-node115-new23-risk-538-proof
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 "$p/verify.py" > work/538-replay.log && cmp "$p/offline.log" work/538-replay.log

Uses pyelftools and Capstone, with work/538-proof as the Cargo target directory.
The verifier runs the following with CARGO_BUILD_JOBS=2 and
RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings".

    cargo +1.95.0 build -q --release --locked --offline --bin recon --manifest-path src/node115-risk-oracle-writer-inline/Cargo.toml
    cargo +1.95.0 test -q --release --locked --offline --bin recon --manifest-path src/node115-risk-oracle-writer-inline/Cargo.toml -- --exact tests::reference_guard_count_and_payload

## Change and boundary

src/node115-risk-oracle-writer-inline/src/l1.rs delegates is_empty to BTreeMap or
VecDeque. main.rs applies the Serde skip predicate specifically to ReferenceOracle.pxdg.
Previously the derive always emitted four fields. No changes to the other maps,
the unused collect_map wrapper, or dependencies. The model uses serde 1.0.229,
rmp-serde 1.3.0, rmp 0.8.14, chrono 0.4.38 and tikv-jemallocator 0.6.0.

The Rust test checks 0, 1 and 2 guards across both map arms, named and positional
formats and owned and borrowed sinks (24 outputs). The empty deque has capacity.
Empty headers are 83/93 hex with no pxdg. For nonempty inputs the test expects
84/94, the same prior fields, the named key only in map mode and the guard
sequence. It reuses the map serializer for payload bytes, so it tests inclusion
and framing only. No node execution or claim about inner guard encoding.

## Observed

The log follows actual Oracle PLT32 section relocations to the Ror implementations.
Both parent objects equal the prior RE-007-i3916-risk-oracle-writer-inline bodies.bin.
Their raw differences against #115 are 118/1535 and 122/1243, confined to 124 and
128 relocation bytes respectively. No linking or target operands used in the build.
The verifier parses the four indexed .eh_frame entries and checks decoded branch
destinations against instruction boundaries within each FDE.

* 0x2d186ff calls 0x25d5e70. At 0x25d5e91 the input word at +0x90 goes to
  r13. Comparing with one and subtracting carry from four in edx yields three
  only for zero. The catalogue identifies 0x25e7540 and 0x25e7c10 as map and
  array length writers. After the config call 0x2751fa0, zero jumps at 0x25d6194
  to 0x25d62b5 past the key and 0x22096a0. Named mode uses a4 and two
  0x2317660 slice writes. The key resolves to pxdg at 0x459efc.
* 0x2d18faf calls 0x25d63c0. The same count sequence starts at 0x25d63e1,
  with length helpers 0x25e7670 and 0x25e7940. After 0x2752810 the jump at
  0x25d667f skips to 0x25d66bd past write_str 0x25e8750 and the L1Map writer
  0x2a80bc0. That writer receives +0x78 and reads +0x18 in both arms
  (0x2a80be5 and 0x2a80bf7), independently accounting for +0x90.
  Both jumps are inverted separately in scratch buffers and rejected by the
  same decoded gate check before considering the pinned digest as a control.

The 19-byte count calculation is raw equal at object offset +0x24 in each
callee, with no relocations. The compiled conditional excerpts and their PC32
key and PLT32 write_str relocations are in offline.log. Helper names use
existing catalogue attribution, not independent whole-helper matches.

## Inference and limits

The shared length and skip predicate indicate omission on emptiness. Type names
and placeholder records remain inferred. Original Ror sizes were 1947/1604.
After the fix they are 1956/1608 versus 1345/853. In particular the owned key
write and config inlining differ. A scratch out-of-line config trial yielded
1316/996 and also missed. No complete Ror row, placement, unwind equivalence,
new coverage or gate credit is proposed.

make doctor passed. Before edits make verify stopped on a packet hash for
src/evm-rpc/src/handlers.rs. After edits it stopped on this crate's main.rs.
Integration must refresh the previous packet's main.rs and l1.rs hashes if
accepting these changes. That packet was outside write scope.

CARGO_BUILD_JOBS=2 python3 -m unittest tests.test_risk_oracle_writer_inline_115
passed 3/4. test_rebuild_is_identical could not select the borrowed symbol
because the packet expects B1x_14FallibleWriter and this checkout produces
B1y_14FallibleWriter even with the base sources. Both original and changed
objects matched the saved bodies at offsets 0 and 1535. The replay verifies
the changed objects directly and requires both sink variants.
