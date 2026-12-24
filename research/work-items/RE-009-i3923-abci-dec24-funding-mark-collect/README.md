# RE-009 #3923 · Parallel funding mark collectors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: does the closure already matched in the sequential fold
0x24e5d00 also give the parallel collectors that call the same premium function 0x44d9060?

## Result

| Range | Role | Raw equal | Equal outside relocations | Fields |
| --- | --- | ---: | ---: | ---: |
| 0x5b32600..0x5b32a03 | collect, second copy | 949/1027 | 931/931 | 24 |
| 0x5b32a10..0x5b32e13 | collect, first copy | 949/1027 | 931/931 | 24 |
| 0x5b34d90..0x5b35336 | helper, first copy | 1378/1446 | 1358/1358 | 22 |
| 0x5b39440..0x5b399e6 | helper, second copy | 1377/1446 | 1358/1358 | 22 |

4,946 bytes, relocation-qualified, not raw-equal. The exception tables are equal too. All four are rayon generics
(`from_par_iter::collect_extended` and `bridge_producer_consumer::helper`) and are tagged `vendored-crates`;
they are no first-party credit. Component `exchange` as for the for_each pair called by the same two functions
([packet](../RE-009-i3923-abci-dec24-rayon-outer-foreach/README.md)).

## Observations

- Source shape: `ids.into_par_iter().filter_map(pick).collect()` over an owned `Vec<u64>`. `pick` skips assets in a
  B-tree set, indexes two vectors with `asset % 10000`, calls the premium function and falls back to the oracle word.
  The behaviour was described from the original bytes by [RE-014](../RE-014-funding-collect-115/README.md); the
  closure is the one of [RE-007](../RE-007-risk-mark-115/README.md).
- #115 has two copies. 0x5b32a10 calls 0x5b34d90, which joins through 0x59ee9f0; 0x5b32600 calls 0x5b39440, which
  joins through 0x59ef040. The probe has two copies as well and each is checked against its own chain.
- Panic texts match. Library Locations match in file, line and column: `rayon/src/vec.rs` 197:9 and 221:35 and
  `core/src/iter/traits/accum.rs` 204:1. That fits rayon 1.10.0, which #115 keeps in `z_vendor/rayon`.
- The two index panics in #115 are at `l1/src/books.rs` 14:16 and `l1/src/clearinghouse/oracle/oracle.rs` 438:18.
  Our stand-ins panic elsewhere, so these positions are observations and not matches.

## What gave the match

- `relocation-model=pie`. Without it `in_worker` reads the worker thread through a call, is five bytes longer
  and other inlining follows from that.
- The helper needs `consume_iter`, `split_at` and `ListVecFolder::complete` in its codegen unit and `in_worker` in
  another. The functions in `ballast` do nothing but move that boundary; no body compiled from them is compared.
- `complete` is inlined only when it has a single caller, so the two copies use two row types with one layout.

## Inference and limits

- The two row types are a build fact that fits. In #115 both copies share the list drop 0x567a4a0 and `grow_one`
  0x59621c0, while the probe has one of each per row type. A single row type in the original is just as possible.
- The unit count, the ballast and the crate split are ours and say nothing about the original crate graph.
- 0x44d9060 is only declared here. The two callers of the collectors, 0x54a9c70 and 0x54b66b0, are open.
- No gate changes.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-i3923-abci-dec24-funding-mark-collect/verify.py --self-test --rebuild
    python3 -m unittest tests/test_abci_i3923_dec24_funding_mark_collect_115.py

`--rebuild` compiles `probe/` twice in different directories, each with an empty CARGO_HOME, and compares both with
`bodies.bin`. Rayon and its dependencies are path patches to vendored crates in `src/`; `Cargo.lock` has no registry
entry. `--self-test` requires 12 corruption controls to fail for the stated reason. Output: [offline.log](offline.log).
