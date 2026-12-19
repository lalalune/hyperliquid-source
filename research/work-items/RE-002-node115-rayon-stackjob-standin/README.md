# RE-002 #11389 · rayon StackJob drop at 0x29f2090 from a layout stand-in

Static Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. No node, visor or probe execution;
the harness binary run in build.sh is our own build.

## Result

One window, 0x29f2090, 334 B, relocation-qualified, not raw-equal. It replaces the hse partial row
node115-i3929-hse-29f2090 (candidate built with PayCopy<6>, 48-byte elements: it differed at offsets 187 and 191,
the element-size encoding shl 2 / lea [rax+rax*4]). Component foundation, dependency vendored-crates (rayon_core).

## Observations (build.log, offline.log)

- The body is drop_in_place of a rayon_core StackJob for join_context::call_b of
  bridge_producer_consumer::helper<DrainProducer<T>, MapConsumer<ListVecConsumer, F>> with result
  LinkedList<Vec<U>>, as emitted by into_par_iter().map(F).collect::<Vec<U>>() (rayon 1.10.0, rayon-core 1.12.1,
  the exact releases in RE-002-node115-data-objects/crate-releases.json).
- #115 frees result vectors with cap * 20 bytes, so U is 20 bytes (alignment at most 4).
- #115 stores 8 as the dangling pointer of the taken DrainProducer slice (offset 23), so T has alignment 8.
  A first stand-in with T = U = [u32; 5] differed at exactly that byte; T = u64 newtype fixes it.
- No element drop is called for either T or U: both are trivially droppable in this instance.
- research/work-items/RE-009-abci-begin-tree-job registers the same 334-byte shape at 0x5a553a0 from a
  FilterMapConsumer probe (pairs of references in, 20-byte keys out) and names 0x29f2090 as a peer with the same
  four destinations. The consumer type does not change these bytes, so either form fits.
- Direct call: 0x63f0a50 (_Unwind_Resume). Two direct callers in #115, 0x2951b6a and 0x2955efa (unregistered).

## Limits

- The stand-in fixes sizes and alignments only. The concrete T, U and F, and the owner of the calling code, are
  not established; the label says so.
- Relocation fields are compared as fields; their target values come from #115, not from a link.

## Reproduce

    bash research/work-items/RE-002-node115-rayon-stackjob-standin/build.sh work/rjsj
    python3 research/work-items/RE-002-node115-rayon-stackjob-standin/census.py
    python3 tools/run_tests.py --only tests/test_rayon_stackjob_standin_115.py

build.sh needs crates.io or a filled cargo cache and the vendored jemalloc paths in harness/Cargo.toml.
census.py without arguments needs only the target and pyelftools; its output equals offline.log. New code is MIT.
