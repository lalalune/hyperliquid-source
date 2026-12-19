# RE-002 #11389 · Vec<T>::push at 0x2e223f0 and 0x3913e20 from layout stand-ins

Static Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. No node, visor or probe execution.

## Result

Two windows, 92 bytes each, relocation-qualified, not raw-equal: 5 relocation fields each. They replace the hse2
partial rows whose candidate was clap_builder MKeyMap::push; clap 4 is not linked in #115, see
RE-002-node115-clap4-stand-in-labels. The labels name the generic function and the element layout only: the
element types are not established. Dependency rust-alloc. Component consensus for 0x2e223f0, because its unwind
path drops the element with the consensus Message drop 0x2df9a70; foundation for 0x3913e20, drop 0x38f74f0.

## Observations, see offline.log and build.log

- Both bodies are Vec<T>::push: compare len with cap, call RawVec::grow_one through the GOT when full, memcpy
  the element at len * size of T, len += 1. Size of T is 0x178 = 376 B at 0x2e223f0 and 0x128 = 296 B at
  0x3913e20. On unwind they call the element drop directly, then _Unwind_Resume, with a panic_in_cleanup pad.
- In the harness the element types live in an upstream crate, dep/, that instantiates push itself. Then the
  downstream push reaches grow_one through the GOT, as in #115, following the vendored-crates-p01 finding that
  GOT calls to generic alloc functions are upstream-exported instances. The element types have non-trivial drop
  glue with a field whose Drop may panic, so the glue stays a direct call and the cleanup pad is emitted.
- Controls: each built body is rejected at the other address, where only the element-size bytes differ.
  Earlier attempts in build order: a local element type gives 85 B with a direct grow_one call and no
  cleanup pad; a Drop impl defined upstream gives 93 B with a GOT call for the drop.

## Reproduce

    bash research/work-items/RE-002-node115-vec-push-standins/build.sh work/vps
    python3 research/work-items/RE-002-node115-vec-push-standins/census.py
    python3 tools/run_tests.py --only tests/test_vec_push_standins_115.py

The census.py output equals offline.log. build.sh needs crates.io or a filled cargo cache and the vendored
jemalloc paths in harness/Cargo.toml. New code is MIT.
