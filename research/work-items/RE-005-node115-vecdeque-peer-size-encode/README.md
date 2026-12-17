# RE-005: node 115 0x5826f50 <VecDeque<(NodeIp, PeerInfo)> as Encode>::encode, SizeWriter (448 B), relocation-qualified match

- Target: artifacts/node/115/hl-node, Linux x86-64 node 115,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Lane: serialization (audit issue 3929). The identity gate stays false.
- Newly registered window: node115-re005-vecdeque-peer-size-encode-5826f50 in
  research/byte-windows/dep-vendored-crates-06.json, component node-runtime, dependency vendored-crates. The body is
  the bincode 2.0.1 impl Encode for VecDeque<T> monomorphized for a node-runtime element type, so it is not
  first-party credit. Its VecWriter sibling 0x58272e0 is registered the same way by
  RE-008-node115-vecdeque-entry-size-encode (component node-runtime, dependency vendored-crates).
- Harness: copied from RE-008-node115-vecdeque-entry-size-encode/harness with two changes: codegen-units 16
  (was 3) in harness/Cargo.toml, and app/src/lib.rs gains the module peers (NodeIp, PeerInfo, Outer3) and the
  extern fn outer3_size. verify.py is adapted from RE-008's verify.py: one target, a fourth PATCH, destination
  checks for this window's relocations, and its own control list.
- Fork source: bincode 2.0.1 from the cargo registry (checksum pinned in harness/fetch/Cargo.lock) plus four
  patches listed in verify.py. The first three are RE-008's. The fourth adds inline(never) to
  impl Encode for u32::encode. It is inferred from #115, where <u32 as Encode>::encode with a SizeWriter encoder is
  the standalone function 0x58220e0, called from this window and from other functions. It is not observed source.

## Observations (offline.log)

1. verify.py builds the harness twice (rustc 1.95.0, release, lto thin, codegen-units 16, overflow-checks,
   cdylib with --emit-relocs). Both builds give the same 448 B instance. It equals 0x5826f50..0x5827110 in all
   416 non-relocation bytes (420/448 raw) under 8 relocations. Single-bit mutations flip the comparison exactly on
   the relocation bytes.
2. Relocation destinations, decoded at 115 and checked against the build: varint_encode_u64 0x5822b90 (twice) and
   <u32 as Encode>::encode 0x58220e0, both already registered serialization windows; 0x459e6c holds 4 zero bytes
   (the u32 variant index 0) in both; two different Location objects, 0x64b0ef0 and 0x64a1e28, are both
   z_forks/bincode-fork/src/enc/write.rs:78:9 (SizeWriter::write), and the build also emits two separate
   Locations with that string, line and column; the add-overflow panic GOT slot 0x64df520 (twice) is RELATIVE to
   the registered 0x1681da0.
3. Controls (--controls): codegen-units 16 and 8 give the relocation-qualified 448 B instance. Without the
   fourth patch, and at codegen-units 3, no 448 B instance is produced.
4. The only direct caller is 0x5aaad87 in the registered SizeWriter <&GossipRpcResponse as Encode>::encode
   0x5aaac40 (verify.py checks the call).

## Inferences

- The element is the 24-byte (NodeIp, PeerInfo) of the registered node/src/gossip_rpc.rs window 0x5aaa630. Here it is
  encoded inline: NodeIp::Ip as u32 0 then the 4 octets, then PeerInfo { verified: bool, connection_count: usize }.
  The same element layout is decoded by RE-005-node115-serialization-peer-entry-decode (0x5aaa460).
- 0x64a1e28 is a SizeWriter::write Location emitted in a different codegen unit from the bool write's
  Location 0x64b0ef0. In the build, the
  octets write likewise comes from another codegen unit at codegen-units 8 and 16, but not at 3.

## Unknowns and limits

- Whether the real fork marks u32 encode inline(never), or LLVM keeps it out of line for another reason, is not
  established. RE-008 matches 0x5828000 and 0x58272e0 at codegen-units 3. This window needs 8 or 16. Which
  partitioning the node crate really used is unknown.
- NodeIp and PeerInfo are written to the observed layout and wire order. Outer3 is a placeholder.
- Byte identity is relocation-qualified: the 32 relocation bytes are resolved at 115 and reported, not rebuilt
  by a final link.

## Reproduction

    cd research/work-items/RE-005-node115-vecdeque-peer-size-encode && sha256sum -c MANIFEST.sha256 && cd -
    python3 -B research/work-items/RE-005-node115-vecdeque-peer-size-encode/verify.py
    python3 -B research/work-items/RE-005-node115-vecdeque-peer-size-encode/verify.py --controls
    python3 -m unittest tests.test_serialization_vecdeque_peer_size_encode_115 -v
