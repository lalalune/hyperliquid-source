# RE-002 #11389 · Labels that name clap 4 types are layout stand-ins

Static Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. No execution.

## Result

Label fix only, no change of windows, bytes or credit. 55 node115 windows had labels naming clap_builder or
clap_lex types, for example drop_in_place<clap_lex::RawArgs> and clap_builder MKeyMap::push. 52 are
relocation-qualified rust-core drop-glue windows from the wave20 link packets, one is an FDE twin, and two are
partial hse2 candidates. Each label now starts with a stand-in prefix; the old text is kept after it.

## Observations, see offline.log

- The strings clap_builder, clap_lex and clap_derive occur 0 times in the target.
- The target holds 11 panic paths under z_vendor/clap/src/, such as src/app/parser.rs and
  src/args/arg_builder/option.rs. That is the clap 2.x source layout.
  RE-002-node115-data-objects/crate-releases.json fits clap 2.34.0 exactly over 66 panic positions.
- So the compiled bodies came from clap 4 types with the same layout, not from those types.

## Not done

The two partial push rows are Vec<T>::push for other element types: at 0x2e223f0 T is 376 bytes and its unwind drop
is the consensus Message drop at 0x2df9a70; at 0x3913e20 T is 296 bytes, drop 0x38f74f0. A rebuild with
stand-in element types is the next step. The concrete types behind the drop-glue windows are not established.

## Reproduce

    python3 research/work-items/RE-002-node115-clap4-stand-in-labels/relabel.py
    python3 tools/run_tests.py --only tests/test_clap4_stand_in_labels_115.py

relabel.py output equals offline.log; write.log is the --write run. New code is MIT.
