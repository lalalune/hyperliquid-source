RE-012 #3927: EVM snapshot page write future of node/src/evm_kvs.rs (0x2ae3cc0, 1,311 B)
========================================================================================

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: nothing from the node is
executed, no gate is requested.

Result
------

The poll function at 0x2ae3cc0 (1,311 bytes, owner node-runtime by own-location node/src/evm_kvs.rs:101 in
RE-001-node115-function-owners) matches a Rust 1.95.0 rebuild of harness/src/bin/evm-write.rs at 5 codegen units:
1,139 of 1,139 bytes outside 43 relocation fields are equal (1,140 raw-equal bytes), and the checker of
RE-001-node115-unit-sweep binds every field consistently. The harness compiles the repository's net-utils writer
(src/net-utils/src/tcp/write.rs) and bincode-fork from source; it is the driver of
RE-012-node115-transport-message-encode with a new binary.

The reconstructed function:

    pub async fn write_batch(stream: &mut Stream, msg: EvmKvsMsg) -> Result<f64, E> {
        let start = Instant::now();
        stream.write_bincode(&msg, false, "write evm kv batch").await.map_err(|e| E::EvmKvsWrite(e.to_string()))?;
        Ok(elapsed(start))
    }

Observed
--------

- Callees: 0x2701050 is the net-utils encode::<EvmKvsMsg, false> (registered by RE-012-node115-transport-message-encode);
  0x2b7a290 is the shared write_timed poll (registered, RE-012-node115-tcp-write-polls). The state at +0x70 is
  {Delay 0, 60.0, stream, bytes}, ChunkTimeout::DEFAULT of write_bincode. The literal at 0x605c43 is
  "write evm kv batch" (18 bytes); the blocking flag is the constant false.
- Rows are 32 bytes, two (pointer, length) pairs: the node type is Vec<(Box<[u8]>, Box<[u8]>)>. The repository adapter
  net_utils::stream_protocols::EvmKvsMsg uses ByteVec (Vec<u8>) and gives a 48-byte stride, so the harness defines
  the boxed-slice enum with the same Encode body. Done is the isize::MIN capacity niche (neg/jo before the drop).
- The output is 72 bytes with a byte tag: 0x44 = Ok(f64 seconds), 0x3f = an error variant holding the
  anyhow error's to_string() (Formatter options 0x60000020, then the anyhow vtable drop), 0x45 = Pending. This is
  the Result<_, E> whose JoinHandle poll 0x2e4b110 (RE-009-i3912-block-read-join-poll) uses 0x45 for JoinError and
  0x46 for Pending. E is a stand-in with 68 variants; a variant with an align-1 first field (A(u8, [u64; 8])) is
  needed for the byte Pending store (A([u64; 8]) gives a qword store).
- Elapsed: Instant::now().checked_duration_since(start) as seconds, 0.0 when it is +inf (ucomisd with 0x459010).
- Panic locations in #115: node/src/evm_kvs.rs:101:89 (async fn resume panics) and net_utils/src/tcp/write.rs:11:17.
  Only the alloc string.rs location is equal (1 of 5); they are data, outside the compared code bytes.

Build conditions (raw outputs in offline.log)
---------------------------------------------

- A second user of write_bincode (TcpGreeting) keeps the write_timed poll out of line, as in the node.
- The poll must be awaited by a parent future (send_pages: one await per page, then Done, like 0x2ae27c0) and not
  have its address taken: the address-taken root gives 1,314 bytes with one extra mov rax,r14.
- Codegen units of the driver: 1 unit inlines everything; the sweep in offline.log lists the sizes per count.

Inferred and limits
-------------------

- E, its variant names and the page loop send_pages are layout stand-ins; they fix sizes and the tag values, not
  the node's names. The window counts as node-runtime code compiled from this source, not as the node's error type.
- Relocation fields are bound to #115 addresses by the checker's census of the rebuilt object.
- check.py rewrites absolute build paths of src/ path dependencies in panic-location records to repository-relative
  form, so records.json does not depend on the checkout location.

Reproduce
---------

    python3 research/work-items/RE-012-node115-evm-kvs-batch-write/check.py --out $TMPDIR/sweep
    python3 tools/run_tests.py --only tests/test_residual_unit_sweep_115.py
