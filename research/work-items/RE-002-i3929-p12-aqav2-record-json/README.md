RE-002 (issue 3929, part list vendored-crates-p12): Aqav2TokenInfo pretty JSON writer and its history-row writer
=================================================================================================================

Target: Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only; the node was not executed.

Result
------
6 new windows, 3,906 bytes, 3,432 raw-equal. Every byte outside relocation fields is equal
(tools/byte_progress.compare, relocation qualified) for two compiled bodies of src/main.rs
(rustc 1.95.0, cargo release, ThinLTO, overflow checks, 8 codegen units, -Cllvm-args=-import-instr-limit=400):

| Window | Bytes | Raw-equal | Function |
|---|---:|---:|---|
| 0x2928940 | 968 | 853 | Serialize for Aqav2TokenInfo to &mut serde_json::Serializer<&mut Vec<u8>, PrettyFormatter> |
| 0x3c462e0 | 968 | 866 | same body, second crate copy |
| 0x5a2ae40 | 968 | 856 | same body, third crate copy |
| 0x29299e0 | 334 | 283 | Serialize for the h row (keys s, r, i, a), same serializer |
| 0x3c47140 | 334 | 288 | same body, second crate copy |
| 0x5a2bd40 | 334 | 286 | same body, third crate copy |

Numbers, operand checks, key literals and callees are in offline.log and census.json.

Observations (node #115)
- 0x2928940 opens an object with the pretty formatter (indent counter at serializer +0x18, overflow panic Location
  line 664, column 42 of serde_json ser.rs) and writes keys tes, trs, tea, erc through the outlined
  Compound::serialize_key 0x26077c0. tes and trs go to impl-serde serialize_raw 0x2630fd0, tea and erc to the
  registered alloy Address JSON writer 0x298b150. ie and ts use the outlined serialize_entry 0x25a2440 and 0x2597070,
  wo and h the 55-byte serialize_field wrappers 0x293b070 and 0x293b9a0; SerializeStruct::end is 0x293bcc0.
- 0x29299e0 writes keys s, r, i, a (one-byte literals) through serialize_entry 0x2597070 (u64), 0x25a16e0 (f64),
  0x2597070, 0x25a2440 (bool). Its only caller chain is 0x293b9a0 (field h of 0x2928940) -> 0x25a9b30 ->
  collect_seq 0x254d910 -> 0x29299e0, so it is the row of the h map. An earlier README (trading-state rematch) called
  0x29299e0 a FeeRateMap writer; that name was wrong.
- The second and third copies call their own copies of every callee (census.json, callees).

Source
------
src/main.rs is the pretty JSON harness of RE-011-node115-evm-json-pretty-22eab20 (structs F0..F59, L1ToEvm*,
grow; prims crate unchanged) plus two modules: aq, the Aqav2TokenInfo model of RE-002-i3929-p12-aqav2-record-rmp
(primitive-types 0.12.2 H160 for tes/trs, alloy-primitives 1.6.1 Address for tea/erc, bool, u64; L1Map rows as
layout stand-ins), and hx (three structs with H256, H512 and H128 fields). The record is serialized as one field of
the harness root (All.aq: Vec<Info>), like the other company types.

Build devices and controls (offline.log)
- The company (RE-011 structs and hx) gives serialize_key, serialize_raw, serialize_entry and SerializeStruct::end
  enough callers to stay outlined as in #115 (a scratch build without the company inlined them; not logged).
  hx only exists to add callers of serialize_raw; #115's other users are not identified.
- -Cllvm-args=-import-instr-limit=400 is a build device. At 250 the Info body is 979 bytes and
  does not qualify (offline.log, second build): it copies the 16-byte Compound to a new stack slot before calling
  SerializeStruct::end, where #115 passes the original slot. The history row qualifies at both limits.
  Which flag or code shape made #115 elide that copy is not known; only the effect is reproduced.
- Other codegen-unit counts were tried in scratch builds and gave other Info sizes; they are not logged here.

Ownership
---------
Aqav2TokenInfo is the spot-EVM token record whose decoders and rmp writer are registered under foundation; its
derived Serialize bodies are registered as foundation first-party code (dependency none). The owners table has
these extents as lead / crate:serde_json by library Location only.

Unknowns
--------
- The row type name of h and whether ts is a newtype are not established.
- 0x2929cf0 (838 B, 3 copies) looks like the rmp writer of the same row (key a as a literal); not matched here.

Replay (repository root, Linux x86-64, Rust 1.95.0, Python 3 with capstone and pyelftools)
----------------------------------------------------------------------------------------------

    p=research/work-items/RE-002-i3929-p12-aqav2-record-json
    (cd $p && sha256sum -c MANIFEST.sha256)
    T=$(mktemp -d)
    (cd $p && CARGO_TARGET_DIR=$T CARGO_INCREMENTAL=0 RUSTFLAGS="-Csave-temps -Cllvm-args=-import-instr-limit=400" cargo +1.95.0 build --release --offline --locked)
    python3 $p/record.py --check $T
    python3 $p/record.py --verify --rebuild $T
    python3 tools/run_tests.py --only tests/test_p12_aqav2_record_json_115.py
