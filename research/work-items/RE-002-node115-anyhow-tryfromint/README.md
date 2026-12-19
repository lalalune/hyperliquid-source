# RE-002 #11389 · anyhow Error::construct::<TryFromIntError> at 0x2a023e0

Static Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. No node, visor or probe execution;
the harness binary run in build.sh is our own build.

## Result

One new window, 0x2a023e0, 150 bytes, relocation-qualified, not raw-equal. Two more functions of the same
instance compile equal and are checked in offline.log but were already registered as FDE twins and are not
credited: From::from 0x2a02640, 31 B, and object_downcast 0x2a01d00, 33 B.

## Observations, see offline.log and build.log

- The anyhow ErrorVTable at 0x6444ca8 has six slots: object_drop 0x2a018e0, object_ref 0x2a01840, object_boxed
  0x2a01be0, object_downcast 0x2a01d00, object_drop_rest 0x2a01f70, object_backtrace 0x2a01bb0. Six slots and no
  object_reallocate_boxed fit anyhow 1.0.86, the release that fits the anyhow panic locations in
  RE-002-node115-data-objects/crate-releases.json.
- object_downcast compares the 16-byte constant at 0x453a90, 8ecefdea75b681bab4be3e59881f47c6. The harness, built
  with rustc 1.95.0, prints the same bytes for TypeId::of::<core::num::TryFromIntError>, so E is TryFromIntError.
- construct loads that vtable, calls jemalloc malloc through the GOT, and on unwind drops Option<Backtrace> at
  0x29f19b0. From::from calls std Backtrace::capture through the GOT and then construct.
- object_ref is 0x38 past the box and the box is 0x38 bytes: E is zero-sized, as TryFromIntError is.

## Not matched

- object_drop 0x2a018e0 and object_drop_rest 0x2a01f70, 141 B each, stay partial rows from the hse2 census. In
  #115 they inline part of the Option<Backtrace> drop; this harness builds 66-byte bodies that call the whole
  drop. The hse2 candidate, built in a log4rs harness for another E, has the #115 shape but a 0x48-byte box.
- Later: RE-002-node115-anyhow-tryfromint-drops matches both 141-B bodies with four codegen units and replaces the
  two hse2 rows.
- 0x29f19b0 is not the harness Option<Backtrace> drop, which is 360 B; it is 100 B in #115.

## Reproduce

    bash research/work-items/RE-002-node115-anyhow-tryfromint/build.sh work/ahtfi
    python3 research/work-items/RE-002-node115-anyhow-tryfromint/census.py
    python3 tools/run_tests.py --only tests/test_anyhow_tryfromint_115.py

build.sh needs crates.io or a filled cargo cache and the vendored jemalloc paths in harness/Cargo.toml.
The census.py output equals offline.log. New code is MIT.
