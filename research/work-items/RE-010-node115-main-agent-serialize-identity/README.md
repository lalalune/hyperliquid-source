RE-010 #3914 (l1-shared): MainAgent Serialize for the struct-map Vec<u8> rmp serializer
====================================================================================

Target: node #115 (a6e2897c...5301), function <MainAgent as Serialize>::serialize::<&mut
rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>>, complete FDE 0x3be8dd0..0x3be8ff0 (544 B),
one direct caller 0x4149ab8.

Result (offline.log, two identical builds): 544/544 bytes compared, 504/504 non-relocation bytes equal,
10 relocation fields (8 PLT32 calls, 1 GOT call, 1 PC32 string). New window
node115-i3914-l1-shared-main-agent-serialize-3be8dd0 in research/byte-windows/fp-l1-shared.json
(not previously registered; overlaps.py prints nothing).

Observations (target bytes)
---------------------------
- Header: rmp::encode::write_map_len (0x3d4f9a0) or write_array_len (0x3d50540), chosen by the runtime
  struct-map byte at serializer +0x1b; field count 1 or 2 depending on whether field v is None.
- Field v: call to serialize_newtype_struct::<NaiveDateTime> (0x419a5c0, 172-byte FDE, compares its name
  with _ExtStruct) passing the literal "Time" (0x459f78) and length 4.
- Field a: 42-byte stack buffer, indirect call through GOT slot 0x64e4d08 (resolves to 0x2eabb50,
  impl-serde to_hex_raw shape), then rmp::encode::str::write_str (0x41c6610).
- Four do_reserve_and_handle calls (0x43bd910): inline Vec<u8> pushes of the 0xa1 key headers and keys.

Inference (source shape, harness/l1/src/lib.rs, module agent_tracker)
---------------------------------------------------------------------
MainAgent derives Serialize with two fields: valid_until (Option of Time, serde rename "v",
skip_serializing_if Option::is_none; Time is a NaiveDateTime newtype with derived Serialize) and address
(H160 with the impl_fixed_hash_serde shape, serde rename "a"). It is serialized with
rmp_serde::Serializer::new(Vec::new()).with_struct_map(). to_hex_raw is a stand-in in harness/util reached
through the GOT as in the target; its bytes are not claimed.

Layout lever (stated openly)
----------------------------
The target keeps serialize_newtype_struct for NaiveDateTime out of line (25 call sites to 0x419a5c0, 25 to
the twin 0x41a0380; 593 _ExtStruct name compares exist in the binary). The probe reproduces that only when
serialize_newtype_struct and NaiveDateTime::serialize share a codegen unit with MainAgent::serialize while
Time::serialize sits in another unit (checked with -Zprint-mono-items). The harness gets that with
codegen-units = 2 for the l1 package. Control (verify.py --controls): the same source at codegen-units = 16
inlines the newtype call and yields 374/549/580-byte instances, none 544 B. This is a harness layout
choice, not a claim about the node CGU count.

Not claimed / open
------------------
- The sibling for the borrowed-Vec serializer (FDE 0x3be8ff0..0x3be9161, 369 B) is NOT matched: in this
  harness it is inlined into its caller; in other layouts it is 11+ diff lines off. It matched with 0 diff
  lines only under the diagnostic flag -Cllvm-args=-import-instr-evolution-factor=0.5, which is not used
  for any credit.
- The callee 0x419a5c0 (rmp-serde generic, dependency code) is not registered here.

Replay: python3 -B research/work-items/RE-010-node115-main-agent-serialize-identity/verify.py --controls
(rustc 1.95.0, offline vendored crates; never executes either ELF).
