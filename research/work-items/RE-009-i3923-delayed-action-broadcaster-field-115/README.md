RE-009 (issue 3923, part abci-p02): DelayedAction broadcaster field writer 0x3d31750
====================================================================================

Target: Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only; the node was not executed.

Result
------
1 new window, 383 bytes, 348 raw-equal. Every byte outside relocation fields is equal (tools/byte_progress.compare,
relocation qualified) for the compiled body of harness/src/main.rs (rustc 1.95.0, cargo release, ThinLTO, overflow
checks, 16 codegen units; crate pins as in RE-002-i3929-p12-aqav2-record-rmp). The window is credited to
action-wire: its only caller is the registered DelayedAction serializer 0x3beeb30
(RE-022-i3924-delayed-action-vecref-serialize), whose README leaves 0x3d31750 unclaimed because its stand-in field
type (Option<H160>) only fixed the call shape. Commands and outputs are in offline.log.

Observations (node #115)
- 0x3d31750 is called once, from 0x3beee58 in 0x3beeb30, with the field at DelayedAction +0x125.
- It writes the key broadcaster (0x7bae1c, 11 bytes) when the serializer's struct-map flag (+0xb) is set, then reads a
  one-byte tag. Tag 1: write_map_len(1) (0x3d4f6d0), key Broadcaster (0x7b9ef3), the 20 payload bytes at +1 through
  impl-serde 0.4.0 to_hex_raw (GOT 0x64e4d08, relocated to 0x2eabb50) with a 42-byte buffer, then write_str
  (0x41c6110). Tag 0: write_map_len(1), key Evm (0x7b9ef0), then a tail call to 0x3d3fa20, the alloy FixedBytes<32>
  writer of RE-011-evm-fixed-rmp-3d40650.
- The callees 0x3d3fa20 (285), 0x3d4f6d0 (713) and 0x41c6110 (1270) are registered elsewhere and are not claimed here.

Inferences
- The field type is an externally tagged serde enum, declared Evm first: enum { Evm(B256), Broadcaster(H160) }, with
  the H160 from primitive-types 0.12.2 (impl-serde) and the 32-byte payload an alloy-primitives FixedBytes<32>.
  The variant names and payload widths come from the binary; the Rust names of the enum and of the 32-byte type are
  not recovered, so the harness calls them Bc and B256.
- The serializer is rmp-serde 1.3's to_vec / to_vec_named one (FallibleWriter over Vec<u8>, runtime config); the
  build reproduces it, and the RE-022 caller description (&mut Vec<u8>) has the same layout.

Build device
------------
HBc serializes eight broadcaster fields so the field writer has eight users and stays out of line, as it does under
the node's single large DelayedAction serializer. offline.log shows the negative: with one user the writer is inlined
into HBc::serialize and no 383-byte function exists. An earlier extra device (six B256 fields) made no difference and
was removed. HBc is a build device, not a claim about the node.

Unknowns
- The DelayedAction struct itself and the meaning of the Evm payload (for example a contract or hash) are not
  established here.

Files
-----
harness/ (Cargo.toml, Cargo.lock, src/main.rs), specs.json, verify.py (--rebuild, --self-test, --generate),
records.json, bodies.bin, offline.log, MANIFEST.sha256.
