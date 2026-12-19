# RE-002 #11389 · anyhow object_drop and object_drop_front for TryFromIntError, 0x2a018e0 and 0x2a01f70

Static Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. No node, visor or probe execution.

## Result

Two windows, 141 B each (282 B), relocation-qualified, not raw-equal. They replace the hse2 partial rows
node115-i3929-hse2-2a018e0 and -2a01f70, whose candidate was built for another E and differed at offsets 65
and 118 (the box size immediate, 0x48 there, 0x38 here). Dependency tag vendored-crates (anyhow), component
foundation, as the replaced rows had.

## Observations (build.log, offline.log)

- The ErrorVTable at 0x6444ca8 (see RE-002-node115-anyhow-tryfromint) holds object_drop 0x2a018e0 in slot 0
  and object_drop_rest 0x2a01f70 in slot 4. That packet proves E = core::num::TryFromIntError by the
  downcast TypeId. E is zero-sized, so both functions free a 0x38-byte box and compile to the same body.
- The harness (anyhow 1.0.86, tikv-jemallocator 0.6.0, rustc 1.95.0, profile lto = thin, overflow-checks,
  strip = symbols, no --target) built with RUSTFLAGS -C codegen-units=4 emits both functions at 141 B,
  equal to #115 outside 8 relocation fields each. The direct calls resolve in #115 to 0x2325e00 (the
  registered <Vec<BacktraceFrame> as Drop>::drop window) and 0x63f0a50 (_Unwind_Resume), and in the build
  to Vec<T,A>::drop and _Unwind_Resume (relocation symbol list in build.log).
- Control: the same harness with 16 codegen units emits a 72-byte object_drop that calls the
  LazyLock<Capture> drop out of line. The earlier packet's single-unit build gave 66 B.

## Inference and limits

- codegen-units=4 is a build device that reproduces the #115 inlining decision in a small crate. It is
  not a claim about the node's codegen-unit setting (shared findings: #115 leaves codegen-units unset).
- Relocation fields are compared as fields; their target values come from #115, not from a link.

## Reproduce

    bash research/work-items/RE-002-node115-anyhow-tryfromint-drops/build.sh work/ahtfd
    python3 research/work-items/RE-002-node115-anyhow-tryfromint-drops/census.py
    python3 tools/run_tests.py --only tests/test_anyhow_tryfromint_drops_115.py

build.sh needs crates.io or a filled cargo cache and the vendored jemalloc paths in harness/Cargo.toml.
census.py without arguments needs only the target and pyelftools; its output equals offline.log. New code is MIT.
