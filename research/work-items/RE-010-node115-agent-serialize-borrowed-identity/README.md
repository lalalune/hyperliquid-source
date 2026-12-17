RE-010 #3914 (l1-shared): MainAgent and ExtraAgent Serialize for the borrowed-Vec rmp serializer
================================================================================================

Target: node #115 (a6e2897c...5301). Two complete .eh_frame FDEs, both Serialize::serialize monomorphized
for &mut rmp_serde::Serializer over &mut Vec of u8 (runtime struct-map byte at serializer +0xb):

| window | FDE | bytes | non-relocation equal | relocation fields | direct callers |
|---|---|---|---|---|---|
| MainAgent | 0x3be8ff0..0x3be9161 | 369 | 329/329 | 10 | 0x414992f |
| ExtraAgent | 0x3be97d0..0x3be99aa | 474 | 422/422 | 13 | 0x415c7d8, 0x415cafe, 0x415cb98 |

Both come from one committed source built twice (offline.log). New windows
node115-i3914-l1-shared-mainagent-serialize-borrowed-3be8ff0 and
node115-i3914-l1-shared-extraagent-serialize-borrowed-3be97d0 in research/byte-windows/fp-l1-shared.json.
Neither was previously registered, and overlaps.py prints nothing. The struct-map Vec twin of MainAgent
(0x3be8dd0) is the separate packet RE-010-node115-main-agent-serialize-identity.

Observations (target bytes)
---------------------------
- Header via rmp::encode::write_map_len (0x3d4f6d0) or write_array_len (0x3d50270). Keys and string values
  go through rmp::encode::str::write_str (0x41c6110). Key literals: n at 0x7b9b11, v at 0x7ba88c, a at 0x7b9b35.
- v: serialize_newtype_struct for NaiveDateTime (0x41a0380, which compares its name with _ExtStruct), called
  with the literal Time at 0x459f78 and skipped when None.
- a: 42-byte hex buffer filled through GOT slot 0x64e4d08, which resolves to 0x2eabb50 (impl-serde to_hex_raw shape).
- ExtraAgent only: n is written first and skipped when its length is 0. The field count adds 1 for a
  non-empty n and 1 for a present v.

Inference (source shape, harness/l1/src/lib.rs, module agent_tracker)
---------------------------------------------------------------------
MainAgent: valid_until, an Option of Time with rename v and skip_serializing_if Option::is_none, then
address, an H160 with rename a. ExtraAgent: name, a String with rename n and skip_serializing_if
String::is_empty, then the same v and a fields. Time is a NaiveDateTime newtype with derived Serialize
in harness/util. to_hex_raw is a stand-in in harness/util reached through the GOT as in the target. Its
bytes are not claimed.

Layout levers (stated openly)
-----------------------------
The target keeps serialize_newtype_struct out of line: the binary has 593 _ExtStruct name compares. The probe
reproduces that only with particular codegen-unit groupings. This harness uses codegen-units = 3 for the l1
package plus a 100-arm filler function in agent_tracker that only sizes the codegen unit of that module. Control, run by verify.py --controls: the same source at codegen-units = 16 yields MainAgent
374/549/580 and ExtraAgent 767/788-byte instances, none of the target sizes. These are harness layout
choices, not claims about the CGU layout of the node.

The probe has two 369-byte MainAgent instances: the plain borrowed-Vec path and the to_vec_named
FallibleWriter path. verify.py requires both to pass the callee and literal checks and to agree outside
relocation fields, and it records the lower-address one.

Not claimed / open
------------------
- The ExtraAgent struct-map Vec twin 0x3be94c0, 771 B, is not matched. This harness gives a different size.
- The callees are rmp and rmp-serde generics, i.e. dependency code, and are not registered here.

Replay: python3 -B research/work-items/RE-010-node115-agent-serialize-borrowed-identity/verify.py --controls
needs rustc 1.95.0 and the offline vendored crates. It never executes either ELF.
