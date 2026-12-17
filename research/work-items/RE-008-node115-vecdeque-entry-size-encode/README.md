RE-008 node #115: bincode-fork VecDeque encode instances 0x5828000 and 0x58272e0 (596/596 non-relocation bytes, 620 B relocation-qualified)
========================================================================================================================================

Lane: consensus (issue 3926). Two complete .text FDEs, both with `dependency: vendored-crates` because the bodies are the unchanged
bincode 2.0.1 `impl Encode for VecDeque<T>` monomorphized for node element types (not first-party credit):

* 0x5828000..0x5828154 (340 B), SizeWriter encoder, registered in e945854928 as
  `node115-re008-vecdeque-entry-size-encode-5828000`; this revision rebinds its source digest.
* 0x58272e0..0x58273f8 (280 B), VecWriter encoder, newly registered as
  `node115-re008-vecdeque-item24-vec-encode-58272e0`, component node-runtime: its element encode and its
  caller are registered node/src/gossip_rpc.rs functions (see below).

The varint callees 0x5822b90 and 0x5822910 were already registered by another packet.

Result (offline.log)
--------------------

`verify.py` copies bincode 2.0.1 from the cargo registry (checksum pinned in harness/fetch/Cargo.lock) to
`z_forks/bincode-fork` inside a temporary cargo workspace, applies the three PATCHES listed in verify.py, and
builds harness/ twice with rustc 1.95.0 (release, lto=thin, codegen-units=3, overflow-checks, cdylib,
--emit-relocs). Both instances are identical in the two builds. 0x5828000: 340 B, all 324 non-relocation bytes
equal node #115 (329/340 raw). 0x58272e0: 280 B, all 272 non-relocation bytes equal (274/280 raw).
Single-bit mutations of every byte flip the result exactly on the relocation-field bytes.

Relocation fields of 0x5828000 (decoded from node #115, then checked against the build):

* +40 call 0x5822b90, `varint_encode_u64` for SizeWriter (already registered by another packet).
* +241 call 0x4eca960, a complete FDE that encodes the 12-byte field at +0x14, already registered as
  `node115-fp-i3926-consensus-time-size-4eca960` (consensus packed-time SizeWriter encoder).
* +330 PC32 to the `core::panic::Location` 0x64b0ef0: file `z_forks/bincode-fork/src/enc/write.rs`, line 78,
  column 9, equal in the build and #115. In bincode 2.0.1 that line is `self.bytes_written += bytes.len();`
  in `SizeWriter::write`.
* +336 GOT slot 0x64df520, R_X86_64_RELATIVE 0x1681da0, registered as `node115-std-1681da0` whose label names
  `core::num::overflow_panic::add`. The build calls `panic_const_add_overflow`, an add-overflow panic helper
  of the same shape; which of the two names the #115 function carries is not established here.

Relocation fields of 0x58272e0: +40 call 0x5822910, `varint_encode_u64` for the Vec writer (already
registered); +200 call 0x5aaa630, a complete FDE already registered as
`node115-fp-w9-node-runtime-5aaa630`, `<(NodeIp, PeerInfo) as bincode_fork::Encode>::encode`. Its only
caller is the direct call at 0x5aaa95f inside 0x5aaa810, registered as
`<&GossipRpcResponse as bincode_fork::Encode>::encode`. So this instance is
`<VecDeque<(NodeIp, PeerInfo)> as Encode>::encode` (the harness uses a 24-byte stand-in element).

The only caller of 0x5828000 is the direct call at 0x4e09f0c inside FDE 0x4e09dd0, a larger struct encode that also calls
set_size 0x542d860 and 0x5201840.

Controls (offline.log `--controls`): without the EncoderImpl patch, or without the inline attribute on
`varint_encode_u64`, neither window is relocation-qualified; codegen-units=2 inlines both into their callers
and codegen-units=4 gives bodies that differ. The inline patch is what makes 0x58272e0 call the varint with
(writer, value) only, as node #115 does.

Observations
------------

* 32-byte elements; a 20-byte field at +0 is written as one SizeWriter step (`+0x14` with overflow check);
  the field at +0x14 goes to 0x4eca960; the encoder argument is used at +0x10 as the SizeWriter counter.
* 0x4eca960 converts a {i32 date, u32 secs, u32 frac} value with days-from-civil arithmetic, multiplies by
  86400, zigzag-varint-encodes the result through 0x5822b90, then encodes a u32.

Inferences
----------

* The element is a derived-Encode struct or tuple of ([u8; 20], date/time), most likely an address and a
  chrono NaiveDateTime-like timestamp. Field names, the Dt stand-in and the Outer stand-in in
  harness/app/src/lib.rs are placeholders; Outer exists only so the caller lands in another CGU.
* The fork marks `varint_encode_u64` inline or otherwise gives each CGU its own copy; the harness uses an
  inline attribute, which matches the observed calls but is not the only change that could.
* The fork EncoderImpl has 16 bytes before the writer. The harness models them as `prefix: Option<usize>`;
  the bytes are never read in this body, so their real content is unknown.

Unknowns
--------

* What the 16-byte EncoderImpl prefix holds.
* The real names of the 0x5828000 element and of its caller 0x4e09dd0.
* The nearby 0x5826990 (385 B, Vec writer, calls 0x4eca830 and 0x5963a10) is not compared here.

Run
---

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-vecdeque-entry-size-encode/harness/fetch/Cargo.toml
    python3 -B research/work-items/RE-008-node115-vecdeque-entry-size-encode/verify.py
    python3 -B research/work-items/RE-008-node115-vecdeque-entry-size-encode/verify.py --controls
    python3 -B -m unittest tests.test_consensus_vecdeque_entry_size_encode_115
