# Debug formatter of a consensus `Option<BTreeSet<Stage>>` in node #115

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #11390.

## Result

One complete FDE, 0x22f52b0..0x22f5553 (675 bytes), matches outside its 14 relocation fields; 621 bytes are raw-equal.
It is `<&Option<BTreeSet<Stage>> as Debug>::fmt`: `None`, or `Some(` + `{..}` + `)` in plain and alternate (`{:#?}`) form,
with `Formatter::debug_tuple_field1_finish`, `DebugTuple::field` (PadAdapter path), `debug_set` and `DebugSet::finish`
inlined and `DebugSet::entries` called (0x25f8d80, registered on main as a differing-callee copy).
Registered in research/byte-windows/rust-core-p02-stage-set-debug.json, component consensus, dependency rust-core
(the code is core/alloc Debug glue monomorphized over the consensus stage type).

## Observations (offline.log)

- The only reference to 0x22f52b0 is the `lea` at 0x25ffd27 in 0x25ffd10 (registered: foundation LimitedDisplay
  FDE twin), which formats one argument with `{:?}` through a writer capped at 10000 bytes.
- census.py checks the 14 referents in #115: the strings Some, None, `(`, `{`, `}`, `(\n`, `,\n`, `)`, the PadAdapter
  `dyn Write` vtable 0x64078f8, the GOT slot 0x64e00a0 (its RELATIVE value 0x1686bd0 is the vtable write_str slot,
  PadAdapter::write_str), and two calls to 0x25f8d80.
- Two fresh builds give identical bodies (`2 identical builds`).
- Control in the same log: with sixteen codegen units the probe builds a 347-byte formatter that calls a separate
  181-byte `<&BTreeSet<Stage> as Debug>::fmt`. With four units both land in one codegen unit, and after the ThinLTO
  import of `debug_tuple_field1_finish` the devirtualized set formatter is inlined, giving the #115 body.

## Inferences and unknowns

- The element enum `Stage` is the consensus stage type whose Debug is window node115-re008-consensus-stage-debug-ref-2d48550
  (CertifiedTwoChain, CommitTx, CommitBlock, VoteTx, VoteBlock, Propose). The names `Stage`, `Holder` and the capped writer
  in src/main.rs are stand-ins; the element formatter is not reached from this FDE, so the variant list is not tested here.
- Four codegen units is a probe partition that puts the Option and set formatters in one unit; the codegen-unit
  count of the #115 crate is not known.
- The 129-byte capped-writer caller in the probe is not compared with 0x25ffd10.

## Reproduce

`bash research/work-items/RE-001-node115-rust-core-p02-stage-set-debug/run.sh` from the repository root rewrites
offline.log; `python3 research/work-items/RE-001-node115-rust-core-p02-stage-set-debug/census.py` verifies the stored
body against the capture.
