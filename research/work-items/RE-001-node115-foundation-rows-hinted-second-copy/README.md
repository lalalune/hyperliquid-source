# User-to-set L1Map rows visitors, second crate copy (0x5982040, 0x5984e20, 0x59a52e0, 0x59bf8f0)

Status: **matches** for four #115 functions (4,954 B, 4,696 raw-equal bytes; every byte outside the relocated
fields is equal). Compiled from source with rustc 1.95.0 (ThinLTO, 16 codegen units, prefixed jemalloc,
`-Cllvm-args=-import-instr-limit=60`), compared post-ThinLTO with census.py from RE-008-alt-state-decoders.

| Window | Bytes | Function |
|---|---:|---|
| 0x5982040-0x59825d3 | 1427 | `L1Map<User, BTreeSet<AbstractionKind>>` Rows::visit_map, rmp MapAccess |
| 0x59bf8f0-0x59bfd0a | 1050 | same type, Rows::visit_seq, rmp SeqAccess |
| 0x5984e20-0x59853b3 | 1427 | `L1Map<User, BTreeSet<T>>` Rows::visit_map, T not established |
| 0x59a52e0-0x59a56fa | 1050 | same type, Rows::visit_seq |

## Observations, inferences, unknowns
- Observed: all four equal the probe body outside relocations, and census.py classifies every relocated field.
  They are the hinted-capacity (second crate copy) forms of 0x27ba2e0 / 0x27bd040 (visit_map) and 0x27d7d30 /
  0x27dc7f0 (visit_seq); an instruction comparison shows one differing instruction (`mov [rsp+0x18], rbx`
  against `mov [rsp+0x18], 0`, the stored capacity).
- Observed: the four split into two callee families. 0x5982040 and 0x59bf8f0 call from_unique_rows 0x4dbada0,
  dying_next 0x51e4c80 (938 B) and BTreeMap drop 0x524d480. 0x5984e20 and 0x59a52e0 call 0x4dafed0, 0x51e1590
  (834 B) and 0x5242320. In the first copy, the AbstractionKind-set visitors 0x27ba2e0 / 0x27d7d30 call a 938-B
  dying_next (0x2443a40) and the Token-set visitor 0x27dc7f0 (spot-pmr packet) an 834-B one (0x2444c50).
- Inferred: the 938-B family is the AbstractionKind set. The other family's element type is not established
  (it matches the Token-set first copy by callee size only); its windows reuse the body compiled with
  AbstractionKind, which is byte-identical, and their labels say T is not established.
- Unknown: the node's own names for User and the set element types; these are layout stand-ins.

## Source and build devices
`harness/` is a copy of ../RE-001-node115-foundation-level-maps-hinted-5980c10/harness (itself RE-005's L1Map
harness) with `l/src/extra.rs` added and called from `exercise_all`. It decodes `L1Map<User, BTreeSet<AbstractionKind>>`
(AbstractionKind as in RE-008-alt-pair-contexts) and two Unvalidated<String> rows maps, and iterates a
`BTreeMap<User, Kinds>` and a `BTreeSet<AbstractionKind>` by value through the harness's never-inlined
`walk`/`walk_set`. Build devices, not claims about the node:
- `walk` + `walk_set` and import limit 60 together make LLVM inline both Vec::drop and BTreeMap::drop as the
  node does. Measured (same harness): no walks 1230 B; walk_set only 1164 B; walk only 1230 B; both walks at the
  default import limit 1164 B (cgu 4/8/32/64: 1169/1169/1164/1164); both walks at limit 60: 1427 B, equal.
  RE-001-foundation-user-sets needed the same limit for the first copy.
- The level-map visitors of the parent packet do not match at limit 60 (1236 B); they stay in that packet.

## Negative result kept
0x5981140 (814 B, second copy of 0x3759c90, `Rows<Unvalidated<String>, Unvalidated<u64>>`): the probe is
814 B with 14 differing bytes, a three-instruction scheduling swap at +0x57 (the node loads the deserializer
pointer before storing the zero length). The same 14 bytes at codegen units 8/12/16/24/32/64 and import limit 60 (cgu 4: 146).
Not registered.

## Reproduce
`bash research/work-items/RE-001-node115-foundation-rows-hinted-second-copy/build.sh $OUT` from the repository
root builds and runs census.py --verify --rebuild. offline.log holds the commands and outputs. census.json
symbols were rewritten after `--write` to the labels in the table (the tool names the probe symbol).
