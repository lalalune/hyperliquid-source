# RE-014 i3924: [TemplateInstance] slice equality (1 window, 119 B, upstream core instance)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **foundation**, dependency **rust-core** (a std generic instance, not first-party credit).
Static analysis only; the node binary was never run.

## Result

`crate/` is the `RE-001-node115-alt-vote-ordering` crate (MIT) with two extra roots in `src/lib.rs`:
`slice_eq(a: &[TemplateInstance], b: &[TemplateInstance]) -> bool { a == b }` and `map_eq`, a second user of
`L1Map<Text, Text>` equality. Built with rustc 1.95.0 (thin LTO, `--emit-relocs`). The node FDE `0x2941740..0x29417b7`
(119 B) equals the rebuilt `slice_eq` outside its 2 relocation fields (`offline.log`).

Observed: without `map_eq` LLVM inlines the map comparison into `slice_eq` (1,054 B, 17 of 43 instructions equal);
with a second user it stays out of line, as in the node, and the body is exact.

## Observations

- Body: length check, then for each 56-byte element compare the `String` id (length, `bcmp`) and call the map
  equality. It is the length-checking sibling of the registered `equal_same_length` window `0x29341b0`
  (`RE-001-node115-alt-vote-ordering`), which calls the same map equality `0x2e3b250`.
- Only caller: `0x293a3a0` (1,117 B, not registered), which also calls `0x2e3b250` twice; its shape fits the derived
  `PartialEq` of the outcome-deploy operation that holds `named_outcome_template_instances: Vec<TemplateInstance>`
  (best rebuilt candidate 150 of 281 instructions; inference, not a match).

## Unknowns

- 1 unproven destination: the call field at +0x52 points to node `0x2e3b250` (registered as foundation
  `L1Map<48B entry> PartialEq::eq`, 425 B). This crate's `L1Map` is a different implementation, so its equality
  (865 B) does not equal that body and the destination is recorded as unproven in `records.json`.

Reproduce: `python3 research/work-items/RE-014-i3924-template-instance-slice-eq/verify.py --build`.
