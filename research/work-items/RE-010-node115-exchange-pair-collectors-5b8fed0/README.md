# RE-010 #3919: collectors of checked child pairs, 0x5b8fed0 and 0x5ba37b0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `exchange`,
dependency `rust-alloc`.

Question: which source gives the complete FDEs [0x5b8fed0,0x5b90177) and [0x5ba37b0,0x5ba3a57)?

Result: **679 bytes each, all bytes outside 12 relocation fields equal in both.** The compiled function is
`<Vec<(String, String)> as SpecFromIter<_, GenericShunt<Map<slice::Iter<_>, _>, Result<Infallible, Error>>>>::from_iter`, the body
of `rows.iter().map(|row| check(row.clone())).collect::<Result<Vec<_>, _>>()`.

These are the twins that [RE-010-i3919-exchange-pair-collect-23516a0](../RE-010-i3919-exchange-pair-collect-23516a0/README.md) left
open at 695 and 730 bytes. That packet spreads the library modules over units with weights, and its pair is a named struct. This one uses
plain tuples, no weights and the default of 16 codegen units.

## Observations

* The only callers are 0x50f9330 and 0x50f9cc0 (`try_process`, 326 bytes each, already matched). The same build gives those
  bytes too.
* The rows come from `Map::try_fold` 0x543e780: clone both strings, refuse a first string over 100 bytes and a second one over
  3,000 bytes. The first vector holds four pairs of 48 bytes.
* In the node both functions call the same fold, growth and drop functions. The two addresses differ only in the relocation fields.

## Inferences

* Names are ours. The variants of the error other than the length error are stand-ins with the same size and tag range; the release function
  of the error is a stand-in as well.
* Two functions with the same body come from two instances of the same closure. This is modelled with two modules, not
  taken from the node.

## Operands

`verify.py` follows every field into the node and compares what the build has there; [offline.log](offline.log) lists the results.

## Reproduce

```sh
d=research/work-items/RE-010-node115-exchange-pair-collectors-5b8fed0
sh $d/build.sh work/exchange-pair-collectors
python3 -B $d/verify.py --objects work/exchange-pair-collectors
python3 -B $d/verify.py
python3 -B tools/run_tests.py --only tests/test_exchange_pair_collectors_5b8fed0_115.py
```

Needs rustc 1.95.0 and pyelftools. The allocator crate declares the jemalloc calls and is never linked. No node code is run. No
gate changes.
