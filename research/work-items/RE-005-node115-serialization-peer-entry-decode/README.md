# RE-005: node 115 0x5aaa460 <(NodeIp, PeerConnectionStatus) as Decode>::decode (456 B), relocation-qualified match

- Target: artifacts/node/115/hl-node, Linux x86-64 node 115,
  SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 (parsed, never executed).
- Component: serialization (acceptance issue 3907, audit 3929). The identity gate stays false.
- Window: .eh_frame FDE 0x5aaa460..0x5aaa628 (456 B), not registered before this packet; now registered as
  node115-fp-re005-peer-entry-decode-5aaa460 with its 4 relocations recorded.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14) via cargo --release --offline on harness/ (opt-level 3,
  lto thin, overflow-checks, codegen-units 16, tikv-jemallocator 0.6.0), RUSTFLAGS
  -Csave-temps -Csymbol-mangling-version=v0. No -Z or comparison flags.
- Harness: Cargo.toml, Cargo.lock and both package manifests are copied unchanged from
  RE-005-node115-serialization-evmkvs-decode-from-slice/harness. bincode_fork/src/lib.rs is that packet's fork
  with appended impls: usize Decode (out-of-line call target), u8 and bool in the bincode 2.0.1 shape, std
  Ipv4Addr (four raw bytes, no limit claim) and the 2-tuple. app/src/main.rs is new.

## Observations (offline.log)

1. The FDE 0x5aaa460..0x5aaa628 (456 B) compiles to 440 raw-equal bytes and 440/440 equal non-relocation
   bytes, with 4 relocations (16 B). --rebuild compares a fresh build with the committed bodies.bin and
   records.json; --check re-compares the committed body with the target.
2. Relocation destinations at 115: 0x5821150 (registered u32 decode), 0x5821340 (registered usize decode),
   0x93a9f1 and 0x4553c0 (data). static_data.py: 0x93a9f1 holds the 6 bytes NodeIp; 0x4553c0 holds u32 words
   0, 0, 0, 0 (AllowedEnumVariants::Range, min 0, max 0).
3. Negative controls (--negative): codegen-units 1 gives 461 B; negative/main_flat.rs (the same items with
   NodeIp and PeerConnectionStatus in the crate root instead of two modules) also gives 461 B. Neither can
   match the 456 B FDE.

## Inferences

- Element layout at 115: the 24-byte value holds the four octets at +0 (no byte swap, upper four bytes written
  as zero), the count at +8 and the flag at +16. A tuple (NodeIp, PeerConnectionStatus) with
  PeerConnectionStatus (verified: bool, connection_count: usize) gives that layout under rustc 1.95.0; the
  octets at +0 with a 4-byte NodeIp follow from that layout choice, and the zero upper bytes are padding written
  by the compiled store.
- The names follow src/node-runtime (gossip_config RootNodeIp::Ip(Ipv4Addr), gossip_rpc child.rs
  PeerConnectionStatus) and the NodeIp string; the real field names and whether the element is a tuple or a
  struct with the same layout are not fixed by these bytes.
- The module split is a property of this rebuild (it changes codegen-unit partitioning, hence which calls
  are inlined before the ThinLTO link). It is consistent with the repo's module layout but is not proof of the
  original module tree.
- src/bincode-fork/src/de.rs models this element as Record (fixed: u64 from u32::from_le_bytes, flag, value);
  the bytes do not distinguish that from the tuple at the wire level.

## Unknowns and limits

- The sibling instance 0x26e5710 (the Peers copy, 440/456 equal per RE-001-node115-odd-module-replay/peers-budget)
  is not compared or registered here.
- Byte identity is relocation-qualified: the 16 relocation bytes are resolved at 115 and reported, not rebuilt
  by a final link.

## Reproduction

    cd research/work-items/RE-005-node115-serialization-peer-entry-decode && sha256sum -c MANIFEST.sha256 && cd -
    python3 research/work-items/RE-005-node115-serialization-peer-entry-decode/rebuild.py --check
    python3 research/work-items/RE-005-node115-serialization-peer-entry-decode/rebuild.py --rebuild
    python3 research/work-items/RE-005-node115-serialization-peer-entry-decode/rebuild.py --negative
    python3 research/work-items/RE-005-node115-serialization-peer-entry-decode/static_data.py
    python3 -m unittest tests.test_serialization_peer_entry_decode_115 -v
