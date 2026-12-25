# RE-006 #3911 · The peer address serializers from unmodified serde

- Component: `transport`. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run. Nothing built is linked or run.
- Toolchain: rustc 1.95.0, opt-level 3, thin LTO, overflow checks, x86-64 Linux, no other compiler flag; serde 1.0.229 and serde_json 1.0.152,
  vendored in this repository and unmodified.
- Claim: the compiled code of the functions below equals #115 outside relocation fields, and their unwind records are equal. No registry entry and no gate changes.

## Question

[The identity closure](../RE-012-i3911-transport-identity-closure/README.md) keeps 0x26a71c0 and its copy 0x5a2ff40 open under point 2: their body comes from
[error-ip](../RE-008-node115-error-ip/README.md), a build in which `SerializeMap::serialize_entry` of serde_core was edited to `#[inline(always)]`. What happens
without the edit was not recorded. Do these two functions need it?

## Result

**No.** They are the derived serializer of a one-variant enum:

```rust
#[derive(Serialize)] pub enum NodeIp { Ip(Ipv4Addr) }
```

serde_json writes it with `serialize_newtype_variant`, `{"Ip":"1.2.3.4"}`, which never calls `serialize_entry`. The edit served other functions of that build.

| Function | Bytes | What it is |
| --- | ---: | --- |
| 0x26a71c0, 0x5a2ff40 | 365 each | `NodeIp::serialize`, compact JSON into a `Vec<u8>`; both name the text `Ip` |
| 0x25bf330 | 552 | `serde_json::ser::format_escaped_str_contents`, called by it |
| 0x231e050 | 142 | `RawVecInner::reserve::do_reserve_and_handle`, called by it |

What #115 needs instead is a second user of `format_escaped_str_contents`. serde_json calls it from the string writer and from `collect_str`. If only the first
exists, the compiler merges the two and the serializer gets 182 to 283 bytes. The harness therefore has a type that is written through `collect_str`.

## Layouts tried

Codegen units of the program and number of unrelated functions; the serializer is equal in 3 of 21:

| Units | 0 functions | 10 | 40 |
| --- | --- | --- | --- |
| 1, 2, 6, 8, 16 | no | no | no |
| 3 | no | **equal** | no |
| 4 | no | **equal** | **equal, with both callees (this packet)** |

## Limits

- `Text`, `Entry` and the unrelated functions are choices of the harness, not facts about the node. The names of the enum and of its variant's
  type are not in the code; `Ip` is a string of #115.
- The serializer of `Ipv4Addr`, 0x25bd380, and the number writer 0x25be0d0 do not come out of this layout. They do with 3 units and no unrelated
  functions, and with 6 to 16 units.
- 0x5a2ff40 is another copy in #115. The harness has one, which equals both.
- Relocation fields are not placed here. The key operand is followed in #115; the other destinations are checked to be function starts only.
- [results.tsv](results.tsv) has `transport` in each row because the checker takes one component. The two callees are library code.

## Ready for the registry

The rows are in shards of other workers and are not changed here. "Needs an edited library source; serde_core 1.0.229 ..." can go from the rows of 0x26a71c0 and
0x5a2ff40, and so can their row of `builds.tsv` in the closure.

## Reproduce

    p=research/work-items/RE-006-node115-transport-4of4-dec24-peer-ip-serializer
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # the harness twice, about 15 seconds
    python3 -m unittest tests/test_transport_4of4_dec24_peer_ip_serializer_115.py

[offline.log](offline.log) is the output of the second command.
