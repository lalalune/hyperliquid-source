RE-006 / 3921: msgpack encoders of the referral cumulative stats
================================================================

- Component: fees (both windows). The stats struct belongs to the referral state (see Owner); the FDE
  0x273b790 was allocated to the info-api part list by address only. 0x273b550 is on the fees part lists.
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Claim: 2 complete FDEs match outside their relocation fields (relocation-qualified, not raw-equal).
  Both are newly registered in research/byte-windows/fp-fees.json. No progress gate is requested.

| FDE | Rebuilt function | Bytes | Raw-equal | Relocation bytes | Other differences |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x273b550..0x273b78b | Serialize for the stats, rmp Serializer<&mut Vec<u8>> (header via write_map_len / write_array_len calls) | 571 | 496 | 76 | 0 |
| 0x273b790..0x273bb04 | Serialize for the stats, rmp Serializer<Vec<u8>> (header inlined as 0x83 / 0x93) | 884 | 796 | 88 | 0 |

Total 1455 B compared, 1292 raw-equal, 164 relocation bytes (some relocation bytes are equal by chance).
Numbers come from verify.py; offline.log holds the recorded run (a rebuild in an empty directory and
9 negative controls) and the scratch exploration that led to the harness.

Observed
--------

- Bytes: both FDEs equal the rebuilt functions outside relocation fields. Seven relocation constants are
  compared: the three field names (cumVlm, cumRewardedFeesSinceReferred, cumFeesRewardedToReferrer,
  rodata 0x5f60e7..0x5f611c) including the 16-byte loads that start inside a name.
- Calls: one node address per rebuilt symbol over both functions. format_amount is called through GOT
  slot 0x64e5bd8, whose RELATIVE addend is 0x44a61d0, the registered quoted-amount formatter
  (RE-012-info-amount-chain-115, precision ten). The rmp string writers are 0x25e8bf0 (Vec<u8>) and
  0x25e8750 (&mut Vec<u8>); the &mut Vec instance calls rmp write_map_len 0x25e7670 and write_array_len
  0x25e7940; the Vec instance uses do_reserve_and_handle 0x231e050 with its layout arguments.
- Writer type: the Vec instance reads the config at +0x1b (24-byte Vec writer, u16 depth, RuntimeConfig),
  the &mut Vec instance at +0xb. One function serves both struct-map and tuple encodings because
  rmp-serde 1.3.0 keeps the config at run time ((is_named ^ 1) << 4 | 0x83).
- Callers (verify.py checks them): 0x273b550 from 0x2223160; 0x273b790 from 0x2292b8e in 0x2292b00,
  which writes a two-element array of a u64 (rmp write_uint 0x25e9f10) and the stats.

Inferred or unresolved
----------------------

- Field model: three f64 fields with serde(serialize_with) to a function that formats through
  format_amount and calls serialize_str. A newtype field whose Serialize does the same gives a hoisted
  f64 load and a different frame (offline.log), so the node most likely uses serialize_with or an
  equivalent by-reference helper; the exact source form is not proven.
- Struct name ReferrerCumStats is a stand-in (the neighbouring JSON encoder 0x273b200 is registered with
  that label). Type and crate path in the node are unknown.
- Owner: node strings place these keys next to timeJoined, tokenToState and ReferrerState, and next to the
  referrerStates info request. The JSON encoder of the same keys (0x273b200) and the FDEs around it are
  fees in research/work-items/RE-001-node115-function-owners. The (u64, stats) pairs fit a token-to-state
  map, but that is not checked here; 0x2292b00 and its callers are not claimed.
- Build settings that are part of the model: separate crates for the formatter, the types and the rmp
  user; default release codegen-units (16) for the rmp user (codegen-units 1 to 6 do not reproduce both
  functions); company() supplies other RawVec element sizes so that do_reserve_and_handle keeps its
  layout arguments.
- rebuild_match.py is the copy from RE-012-i3921-perp-dex-limits-result-drop with one fix: a constant is
  compared at symbol + addend + 4, the same offset the object constant is read from (references into
  the middle of a string were compared at the string start before).

Reproduce
---------

Requires rustc 1.95.0 on Linux x86-64 and the locked crates of the harness (Cargo.lock; serde 1.0.229 is
yanked and resolves only through it). No captured code is executed.

    python3 -B research/work-items/RE-006-i3921-referrer-cum-stats-rmp/verify.py --self-test
    python3 -B research/work-items/RE-006-i3921-referrer-cum-stats-rmp/verify.py --rebuild --self-test

License: MIT.
