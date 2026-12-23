# RE-002 · dyn Debug vtables of reference types in node #115

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Issue #11390.
Read as data, never executed.

## Claim

235 new `.data.rel.ro` data windows, 7,520 B, are `core::fmt::Debug` trait-object vtables whose Self is a
reference type `&T`: a null drop slot, size 8, align 8 and one method pointer to a registered rust-core window of
core blanket impl of Debug for `&T`. They are registered in `research/data-windows/dep-core-ref-debug-vtables.json`
with dependency `rust-core`. The referent type T is not identified; the label says so.

## Method

- probe.rs and build.sh build, with rustc 1.95.0 at opt-level 3, the vtable of a reference to u64 as dyn Debug.
  probe.o holds it as one 32-byte input section with a single R_X86_64_64 relocation at +24 to the Debug-for-&T fmt
  function. Two builds are byte-identical.
- refvt.py accepts a target object when its 32 bytes equal the probe section (pointer word zero), its only dynamic
  relocation is the R_X86_64_RELATIVE word at +24, the addend starts a registered window with dependency rust-core
  whose label names the Debug-for-&T impl and is not an unmatched candidate, the word at +32 is not a code pointer
  unless a registered data window starts there, and no registered data window overlaps.
- Results in offline.log: 235 accepted; 9 left out because the word at +32 points at code (the object could be
  longer); 2 left out because their method window is listed in
  research/work-items/RE-002-node115-data-objects/contradictions.tsv (its label names a different T).

## Limits

- The method addends are read from the target .rela.dyn; acceptance relies on the label of an already registered
  method window.
- Component: the component of the registered function whose RIP-relative LEA loads the vtable, foundation when users
  span components or none is registered (217 of 235). A default, not evidence.
- The scan rereads the registry; a later registration that covers one of these objects changes the output.

## Reproduce

    P=research/work-items/RE-002-node115-core-ref-debug-vtables
    sh $P/build.sh
    python3 $P/refvt.py
    python3 tools/run_tests.py --only tests/test_node115_core_ref_debug_vtables.py
