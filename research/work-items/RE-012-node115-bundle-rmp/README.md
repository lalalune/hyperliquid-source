# RE-012: MessagePack writers of SignedActionBundle in node 115

- Component: transport worker transport-p01, issue 3911; owner of the code: node-runtime (owners.tsv: both
  functions have one first-party caller). Target: Linux x86-64 node 115, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- 2 complete functions, 1,180 bytes (1,100 raw-equal), newly registered: 0x53cad70 (411 B) and 0x53cb060
  (769 B). Both are equal outside the compiler relocation fields, and their 4 literal operands agree.
  Built from source with rustc 1.95.0, 12 codegen units, vendored crates.
- Static analysis and compilation only. The captured binary is never run.

## Observations

- Both functions write a 3-entry MessagePack map with the keys signed_actions, broadcaster and
  broadcaster_nonce (write_map_len, write_str, write_uint of rmp), and differ in the element sequence
  writer they call: 0x52a3940 (borrowed Vec) and 0x5283290 (owned Vec). records.json lists every callee.
- The broadcaster is written by impl-serde 0.4.0 to_hex_raw (0x2eabb50) into a zeroed 42-byte buffer.
- Field offsets read by the node: Vec at +0, nonce at +0x18, broadcaster at +0x20.
- Both bodies load the nonce only after the key broadcaster_nonce is written.

## Source

- types/src/lib.rs: SignedActionBundle<A> with derive(Serialize), fields signed_actions: Vec<A>,
  broadcaster: H160, broadcaster_nonce: AtomicU64. harness/src/main.rs instantiates both writers.

## Inferences and limits

- With a plain u64 nonce (as in src/node-runtime peer_sync/mempool.rs) rustc hoists the nonce load above
  the key write and the bodies are 414 and 781 bytes (negative control in offline.log). So the node struct
  is not Freeze: some field holds an UnsafeCell. AtomicU64 reproduces both bodies, but Cell<u64> or another
  interior-mutable field would compile alike: the exact field type is open. src/ is not changed.
- The element type is a stand-in; the node element is serialized by the out-of-line collect_seq callees,
  which this packet does not reconstruct. 8 of 11 callees in the build differ in size from the node ones.
- Unwind tables are not compared here, and no gate changes.

## Reproduce

    python3 -B rebuild.py              replay the stored body and reject five altered copies
    python3 -B rebuild.py --callees    list the callees
    python3 -B rebuild.py --build DIR  compile (rustc 1.95.0, vendored crates) and compare

rebuild.py uses engine.py of RE-012-node115-state-encoders. offline.log is the output of these commands.
