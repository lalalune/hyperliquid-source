# RE-001 node 115: serde VecVisitor<Validator>::visit_seq over rmp_serde SeqAccess, 0x58cfdd0 (partial, unequal extent)

Component: foundation, dependency vendored-crates (serde_core 1.0.229 Vec impl instantiated for a first-party
20-byte newtype). Upstream code, not first-party credit.

## Observations (from the node 115 disassembly; numbers recorded in offline.log and compiled.json)

- 0x58cfdd0..0x58d00d9, 778 B, frame sub rsp, 0x78. Size hint capped at 0xcccc (1 MiB / 20-byte element).
- The element is a newtype named "Validator" (name string at 0x936330, length 9) passed to
  deserialize_newtype_struct 0x479cce0 (a custom 20-byte address reader). grow_one is called through GOT 0x64ebf60
  (0x5962f50).

## Result (partial)

record.py builds probe/ (cargo workspace, crate l at 5 codegen units, bin m with thin LTO, rustc 1.95.0, offline,
locked; post-LTO object read; nothing built is run). Built 756 B, frame 0x68. 135 of 182 target instructions are equal with
registers masked (94 with operands exact). This is NOT a match.

## Inferences and unknowns

- Known gap: the target keeps the Vec pointer and length in registers across the element call (it knew grow_one
  does not capture the Vec); the build reloads them from the stack every iteration. IR experiments (not part of this
  packet) gave identical target code when grow_one's captures(none) was unknown pre-link and known post-link in the
  visitor's unit; no source or partition that does this has been found. The same pattern is seen in 0x58c8060.
- probe/l/src/lib.rs keeps a ValidatorSet user so the visitor is not inlined into its reader (a build device).

## Reproduce

    python3 research/work-items/RE-001-node115-rmp-validator-vec-visitor-58cfdd0/record.py --out SCRATCH

tests/test_orderbook_p03_validator_vec_visitor_58cfdd0_115.py checks the body, the record and the registry window.
