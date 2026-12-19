# RE-002 node 115: Option<StarRestriction> MessagePack readers (rust-core-p02, issue 11390)

Three 242-byte functions of node 115 (one shape, allocated to rust-core-p02) are
`<Option<T> as Deserialize>::deserialize::<&mut rmp_serde::Deserializer<..>>` for a
two-variant unit enum `StarRestriction` (variants serialized as `s` and `v`).
They are rebuilt here from source with serde 1.0.229, rmp 0.8.14 and rmp-serde 1.3.0
(rustc 1.95.0, release, Thin<O, overflow checks, jemalloc; 1, 2, 8 and 64 codegen units)
and compared with node 115.

Owner: generic serde/rmp-serde code, registered as `dependency: vendored-crates`,
not first-party credit.

## Result (offline.log)

| start | bytes | raw-equal | references |
|---|---|---|---|
| 0x22a8bf0 | 242 | 226 | every reference equal (callee bodies, enum name and variant data) |
| 0x4d42960 | 242 | 226 | every reference equal |
| 0x4519760 | 242 | 226 | partial: callee 0x2f38e70 (rmp_serde `deserialize_enum`) not reproduced, 549 B in node 115 against 509 B rebuilt |

3 windows, 726 bytes, 678 raw-equal bytes (the 16 differing bytes in each are
relocation fields, each resolved against node memory). Two windows match with every
reference equal; the third matches its own body and leaves one callee open.

## Observations, inferences, unknowns

- Observed: the string `StarRestriction` occurs 3 times in the captured binary;
  the two equal windows reference the same enum-name and variant-table data as the
  rebuild (resolution entries in windows.json).
- Inferred: the field names of the harness structs are stand-ins; only the enum
  name, the variant names and the Option wrapper reach these instances.
- Unknown: why the deserialize_enum callee of 0x4519760 is 40 B longer (probably a
  different reader type or inlining context in its caller crate).

## Reproduce

`python3 research/work-items/RE-002-node115-rust-core-p02-rmp-options/packet.py --verify`
needs no compiler; `--build --match --verify` rebuilds (see offline.log).
The captured binary is read, never executed.
