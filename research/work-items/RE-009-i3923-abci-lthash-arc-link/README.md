# RE-009 #3923 · Does the bytecode caller reach the matching Arc destructor?

ABCI, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 5490024a7f plus the [bytecode update](../RE-009-i3923-abci-lthash-bytecode/).
This uses the [licensed REVM comparison](../RE-002-node115-tokio-revm-bytecode-arc/)
as an input to the ABCI link. No new window or gate.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7 and Rust
1.95.0. From repository root, populate missing locked dependencies
once. Builds run offline. No linked probe or captured binary runs.

```sh
w=research/work-items
p=$w/RE-009-i3923-abci-lthash-arc-link
for d in RE-002-node115-thinlto-wave2-census/w2b RE-002-node115-thinlto-wave3-census/w3_alloy25; do
    cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$w/$d/Cargo.toml"
done
python3 -B "$p/revm.py" >work/arc-linked.log
diff -u "$p/linked.log" work/arc-linked.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [slot and account probe](../RE-009-i3923-abci-lthash-entry-link/)
also needs its eight cached Cargo.lock archives. [revm.py](revm.py)
checks the two corpus lock hashes, checks the REVM 43.0.0 archives
against Wave 3, and builds primitives and bytecode against Wave 2b
alloy-primitives 1.5.2, bytes 1.11.1, bitvec and serde inputs following
RE-002. The bytecode crate uses opt-level 2. The caller uses ThinLTO,
overflow checks and the existing probe allocator. [revm.json](revm.json)
records exact argv arrays and both linked and unlinked comparisons.
Initial capture added `--record`. The build graph is a comparison
configuration. It does not identify the node's exact dependency lock.

## Evidence and limits

* The earlier simplified Arc model emitted a 30-byte slow destructor.
  The current link replaces the model with revm_bytecode::Bytecode and
  uses original_byte_slice for comparison and concatenation. Two clean
  builds agree on all records. The update remains identical to the
  registered 745-byte compiler section at 0x3c28a90, 691 raw and
  685/685 outside fifteen four-byte relocation fields. The encoder at
  0x3c29210 also qualifies. The two target Location records 0x6478270
  and 0x646ec98 and the compiled Location share the suffix
  src/bytecode/mod.rs and coordinates 342:25. Source path bytes differ.
* On the changed, equal and unwind paths, 0x3c28bfe, 0x3c28d30 and
  0x3c28d65 use GOT slot 0x64e4fa8 resolving to 0x5bde820. All three
  linked probe calls resolve via RELATIVE addends to the same linked
  STT_FUNC. Its object body equals the prior RE-002 body and compares
  235/273 raw and 225/225 outside twelve displacement fields.
* [linked.log](linked.log) gives all 21 FDE comparisons and 40 linked
  calls as pairs of target and probe VAs. Each linked body matches its
  object outside compiler relocations. Flipping any of the 40 call
  displacements fails its destination check. No caller, encoder,
  dependency or twin credit is repeated.

## Reads in this link

[readers.rs](readers.rs) replaces the three read forwarders from
the earlier links. It models the [existing EVM table reader
evidence](../RE-015-node115-evm-db-table-reads/) with the observed
pointer at +24 and handle at +64. The result of the pinned read tests
a 32-bit field against one before using the pointer. The ABI probe
assumes the pointer is initialized for that tag. The layout is
inferred and the probe is never executed. Keeping the full-key
concatenation inside its own inlined function drops the temporary
pair before the pinned call. The first version held the pair across
the read, giving 339, 359 and 409 bytes. A repr(u32) enum model
then produced the correct lengths with three differing bytes per
reader, comparing a byte against zero instead of a dword against one.

| Read VA | Callers in this link | Raw | Outside 11 fields |
| --- | --- | ---: | ---: |
| 0x3d48700 | 0x3c287d0 and 0x3c27a20 | 261/301 | 257/257 |
| 0x3d48830 | 0x3c28a90 | 273/313 | 269/269 |
| 0x3d48970 | 0x3c28d80 and 0x3c27ba0 | 330/370 | 326/326 |

Each read also reaches the same 0x3d9e820 concatenation as the three
encoders. The five incoming and three outgoing edges extend the
earlier 32. The reader windows retain their EVM ownership. The
forwarded key constructors, pinned read at 0x3d5e960, decoders,
dynamic error cleanup, DB writes, allocator, final placement and
unwind equivalence in this link remain open. Next check whether the
three key constructors can be compiled into these call paths.
