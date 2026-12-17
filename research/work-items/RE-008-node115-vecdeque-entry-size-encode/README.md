RE-008 node #115: bincode-fork VecDeque<Entry> size encode 0x5828000 (324/324 non-relocation bytes, 340 B relocation-qualified)
==============================================================================================================================

Lane: consensus (issue 3926). One complete .text FDE, 0x5828000..0x5828154 (340 B), newly registered as
`node115-re008-vecdeque-entry-size-encode-5828000` with `dependency: vendored-crates`: the body is the
unchanged bincode 2.0.1 `impl Encode for VecDeque<T>` monomorphized for a consensus element type, so it is
not first-party credit. Nothing else is claimed; 0x5822b90 (the varint callee) was already registered.

Result (offline.log)
--------------------

`verify.py` copies bincode 2.0.1 from the cargo registry (checksum pinned in harness/fetch/Cargo.lock) to
`z_forks/bincode-fork` inside a temporary cargo workspace, applies the two PATCHES listed in verify.py, and
builds harness/ twice with rustc 1.95.0 (release, lto=thin, codegen-units=2, overflow-checks, cdylib,
--emit-relocs). The VecDeque encode instance that calls the out-of-line Dt encode is 340 B, identical in both
builds; all 324 non-relocation bytes equal #115 (327/340 raw). 340 single-bit mutations flip the result
exactly on the 16 relocation-field bytes.

Relocation fields (decoded from #115, then checked against the build):

* +40 call 0x5822b90, `varint_encode_u64` for SizeWriter (already registered by another packet).
* +241 call 0x4eca960, a complete FDE that encodes the 12-byte field at +0x14 (identity: see inferences).
* +330 PC32 to the `core::panic::Location` 0x64b0ef0: file `z_forks/bincode-fork/src/enc/write.rs`, line 78,
  column 9, equal in the build and #115. In bincode 2.0.1 that line is `self.bytes_written += bytes.len();`
  in `SizeWriter::write`.
* +336 GOT slot 0x64df520, R_X86_64_RELATIVE 0x1681da0, registered as `node115-std-1681da0` whose label names
  `core::num::overflow_panic::add`. The build calls `panic_const_add_overflow`, an add-overflow panic helper
  of the same shape; which of the two names the #115 function carries is not established here.

The only caller is the direct call at 0x4e09f0c inside FDE 0x4e09dd0, a larger struct encode that also calls
set_size 0x542d860 and 0x5201840.

Controls (offline.log `--controls`): without the EncoderImpl patch no instance is relocation-qualified
(335 B / 334 B); codegen-units=1 inlines the VecDeque encode into its caller; codegen-units=16 gives 357/359 B
bodies that differ.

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
* The fork EncoderImpl has 16 bytes before the writer. The harness models them as `prefix: Option<usize>`;
  the bytes are never read in this body, so their real content is unknown.

Unknowns
--------

* What the 16-byte EncoderImpl prefix holds, and whether the fork changes varint_encode_u64 itself.
* The real element type names and the identity of the caller 0x4e09dd0.
* Sibling instances near 0x58272e0 (VecDeque of 24-byte elements, element encode 0x5aaa630) and 0x5826990
  (VecWriter variant) are not compared here.

Run
---

    cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-vecdeque-entry-size-encode/harness/fetch/Cargo.toml
    python3 -B research/work-items/RE-008-node115-vecdeque-entry-size-encode/verify.py
    python3 -B research/work-items/RE-008-node115-vecdeque-entry-size-encode/verify.py --controls
    python3 -B -m unittest tests.test_consensus_vecdeque_entry_size_encode_115
