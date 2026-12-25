RE-002 (issue 3929, part list vendored-crates-p12): Aqav2TokenInfo rmp record writer and alloy Address rmp writer
==============================================================================================================

Target: Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only; the node was not executed.

Result
------
5 new windows, 5,109 bytes, 4,814 raw-equal. Every byte outside relocation fields is equal
(tools/byte_progress.compare, relocation qualified) for two compiled bodies of src/main.rs
(rustc 1.95.0, cargo release, ThinLTO, overflow checks, 8 codegen units):

| Window | Bytes | Raw-equal | Function |
|---|---:|---:|---|
| 0x2928fd0 | 1,043 | 960 | Serialize for Aqav2TokenInfo to &mut rmp_serde::Serializer<Vec<u8>> |
| 0x3c45ec0 | 1,043 | 972 | same body, second crate copy |
| 0x5a2aa20 | 1,043 | 960 | same body, third crate copy |
| 0x298c770 | 990 | 959 | alloy-primitives 1.6.1 Serialize for FixedBytes<20> (Address), same serializer |
| 0x3d3f4f0 | 990 | 963 | same body, second crate copy |

Numbers, operand checks and callees are in offline.log and census.json.

Observations (node #115)
- 0x2928fd0 writes a map of 8 entries (fixmap 0x88, or fixarray 0x98 when the serializer's named flag at +0x1b is
  clear) with keys tes, trs, tea, erc, ie, wo, ts, h. tes and trs (record +0x48, +0x5c) are 20-byte values written
  through impl-serde 0.4.0 to_hex_raw (GOT slot 0x64e4d08, relocated to 0x2eabb50) with a 42-byte buffer, then
  rmp::encode::write_str: primitive-types H160. tea and erc (+0x70, +0x84) go through 0x298c770. ie (+0x98) is a
  bool (serialize_bool 0x226a340). wo, ts and h use the registered field writers 0x293efb0, 0x293d540, 0x293ff10
  of RE-004-node115-aqav2-vec-fields.
- 0x298c770 checks the serializer's human-readable flag; otherwise it hex-encodes 20 bytes with const-hex
  (encode_ssse3 0x2a31790) and writes them with write_str 0x25e8bf0.
- Each copy calls its own copies: 0x3c45ec0 calls Address writer 0x3d3f4f0 and field writers 0x3d307e0, 0x3d32b10,
  0x3d318d0; 0x5a2aa20 calls 0x4e2e020 (already registered elsewhere) and 0x5aae4a0, 0x5aaf470, 0x5aaf780.
  The copy windows reuse the two compiled bodies; their relocation fields hold the other copies' destinations.

Source
------
src/main.rs is the RE-004-node115-aqav2-vec-fields probe with real types for four fields (primitive-types 0.12.2
H160 for tes/trs, alloy-primitives 1.6.1 Address for tea/erc) and one build device, struct Extra. The row types of
wo and h (L1Map<i32, u64>, L1Map<i32, History>) are layout stand-ins: the record writer only calls their field
writers, so their encoding is not tested here.

Build devices and controls (offline.log)
- Extra is a second struct with a u64 field under another key length (tzz). It gives
  Compound::serialize_field::<u64> a second caller, so its key stays an argument as in #115 (0x293d540 takes key
  pointer and length). With feature no-extra the key is folded in and the Info body is 1,031 bytes (0 qualifying).
  Whether #115 has such a second caller is not known; only the effect is reproduced.
- At 16 codegen units the Info body still qualifies, but the Address writer is 909 bytes (0 qualifying). 8 units
  reproduce both.

Ownership
---------
Aqav2TokenInfo is the spot-EVM token record whose decoders are registered under foundation
(alt_state_decode::spot_evm::Aqav2TokenInfo); its derived Serialize is registered as foundation first-party code.
The Address writer is alloy-primitives generic code: foundation, dependency vendored-crates.
The name Aqav2TokenInfo and the key set come from RE-007-node115-serde-field-visitors and RE-004.

Unknowns
--------
- Whether ts is a plain u64 or a newtype around one is not decided (both write through write_uint).
- The JSON writer of the same record (0x2928940, 968 B, serde_json PrettyFormatter) is matched in RE-002-i3929-p12-aqav2-record-json.

Replay (repository root, Linux x86-64, Rust 1.95.0, Python 3 with capstone and pyelftools)
---------------------------------------------------------------------------------------------

    p=research/work-items/RE-002-i3929-p12-aqav2-record-rmp
    (cd $p && sha256sum -c MANIFEST.sha256)
    T=$(mktemp -d)
    (cd $p && CARGO_TARGET_DIR=$T CARGO_INCREMENTAL=0 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --release --offline --locked)
    python3 $p/record.py --verify --rebuild $T
    python3 tools/run_tests.py --only tests/test_p12_aqav2_record_rmp_115.py
