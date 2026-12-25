RE-012 node 115 GossipConfigInner serializers (pretty JSON and MessagePack), wave 30
====================================================================================

Target: Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only: the captured binary is read as data.

**Result:** two compiled bodies equal the complete node 115 FDEs 0x56461f0..0x5646407 (535 bytes) and
0x5646410..0x56467cd (957 bytes) outside their relocation fields: 1,300 of the 1,492 bytes lie outside those fields and
none differ. Every external destination pairs one-to-one with a model symbol (19 and 22 destinations) and the LSDA
call-site tables are equal (both have none). Both bodies are equal when the model crate is built with 16 codegen units;
the JSON body is also equal at 8 (survey in offline.log). The relocation fields are zeroed in the compiled bodies and
never filled from the target. That the node crate's own partitioning gives the same result is an inference.

| address | bytes | role | component |
| --- | ---: | --- | --- |
| 0x56461f0 | 535 | <GossipConfigInner as Serialize>::serialize, serde_json 1.0.154 PrettyFormatter into Vec<u8> | node-runtime |
| 0x5646410 | 957 | <GossipConfigInner as Serialize>::serialize, rmp-serde 1.3.0 named map into Vec<u8> | node-runtime |

Observations (from the target bytes)
------------------------------------
- Literals: the deserializer message struct GossipConfigInner with 6 elements at 0x90f9aa directly follows the keys
  root_node_ips, try_new_peers, reserved_peer_ips, n_gossip_peers and split_client_blocks; node/src/gossip_config.rs
  is at 0x449032. Both serializers load the same key literals (0x92a7a4 .. 0x92a7e2) plus chain.
- Field offsets used by both bodies: n_gossip_peers (Option<usize>) at 0, root_node_ips at 0x10, reserved_peer_ips at
  0x28, try_new_peers at 0x40, split_client_blocks at 0x41, chain at 0x42. Key order: root_node_ips, try_new_peers,
  chain, reserved_peer_ips, n_gossip_peers, split_client_blocks.
- split_client_blocks is written only when nonzero. The MessagePack body derives the map length (5 or 6) from it at
  entry and reuses that loaded value for the final field; the JSON body loads it only at the end.
- The JSON body calls the shared out-of-line map entry writers 0x5096950, 0x5072220 and 0x50823d0, serialize_key
  0x510d230, the n_gossip_peers field writer 0x56710b0 and Chain::serialize 0x57c2230 (already registered); the chain
  entry itself is inlined. The MessagePack body inlines the Chain variant names (Local, Sandbox, Testnet, Mainnet at
  0x935ecd..0x935ee0) and calls the rmp bool field writer 0x56783a0 with key, length and value as arguments.
- Only caller of both: 0x50df110, a differing-callee copy of the storage savep body 0x422f030 (MessagePack for a .rmp
  extension, pretty JSON otherwise).

Model (model/, Rust 1.95.0, release, thin LTO, overflow checks, jemalloc; serde 1.0.229, serde_json 1.0.154,
rmp-serde 1.3.0, rmp 0.8.15, anyhow 1.0.86, vendored copies under src/ referenced by relative path)
-------------------------------------------------------------------------------------------------------------
- src/main.rs, module gossip_config: GossipConfigInner with derived Serialize and the field attribute
  skip_serializing_if = "up::is_default" on split_client_blocks.
- up/: Chain (derived Serialize, four unit variants) and a generic is_default<T: Default + PartialEq> in a separate
  crate. st/: savep<T> as in RE-009-node115-checkpoint-savep with stand-ins for the parent preparation and file writer.
- Build devices, not claims about the node source: a companion PeerFlags struct in the same module (several bool fields
  and a second skipped bool) gives the rmp bool field writer more than one call site, so it keeps its key and value
  arguments as in the node; src/company.rs adds 32 small pretty-JSON savep users, a collect_str user and two
  non-byte Vec reserve users, so serialize_key, format_escaped_str_contents and do_reserve_and_handle are shared and
  kept out of line with their generic arguments, as in the node.

Inferences and unknowns
-----------------------
- The predicate: in scratch builds (not logged) a skip predicate defined in the same crate gave a JSON body whose
  split_client_blocks load is hoisted to entry, unlike the node. A generic is_default from another crate gives both
  bodies. The real predicate name and crate are not established.
- Element type of root_node_ips and the exact Chain definition do not enter these bodies (the entries are out of line,
  Chain names come from the literals); RootNodeIp here is a stand-in.
- The unit-count dependence is a property of the model crate partitioning, not a claim about the node build settings.

Reproduce
---------
    python3 -B verify.py --check                     (re-derive records.json from bodies.bin and the target)
    python3 -B verify.py --build /path/dir --check   (also compile the model at the recorded unit count)
    python3 -B verify.py --build /path/dir --survey  (all eight unit counts)
