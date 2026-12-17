# RE-011 #3918 HyperEVM snapshot position tree hits

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Component evm, base 4d9b8924dbfe210eca1d7481e1fbba23c1b67fdb.

## Reproduce

From root with the logged Linux tools, offline locked dependencies and
the sibling position-market-admission probe

```sh
q=research/work-items/RE-011-i3918-precompile-routing/position-tree-hits
bash "$q/replay.sh" >work/tree.log && diff -u "$q/offline.log" work/tree.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log copy only tests/position_snapshot.rs into the baseline
src/evm/tests and run cargo test -q --manifest-path src/evm/Cargo.toml
--locked --offline --test position_snapshot. Thread IDs and timing vary.

## Evidence

Change types: non-ui
Test results: 45 tests passed in each profile and 477804 prior admission cases per profile with zero mismatches. Baseline make verify passed. make catalogue-check failed on stale shared byte coverage (catalogue.log).
Proof of change: both new tests failed before. Snapshot reads now return native five-word results on singleton tree hits and reject corrupt selected child pointers.
Runtime logs: before.log and offline.log. Only independently authored Rust executed for the comparison.

The log shows ELF VAs, actual instructions (text file offset VA minus
4096), FDEs and relative relocations. See position-inputs and
position-market-admission for tuple decoding and group guards.
0x38bec7f passes row+96 into 0x4716be0. Count one compares 16+4
bytes at entry+128 and returns the entry itself on equality. At
0x38beca8 this nonzero pointer overrides the global fallback. The
0x64e7b48 slot resolves to 0x42051d0. NEG overflow selects the tree
only for 2^63. The unsigned scan at 0x4205238 starts with index -1
and displacement 720, incrementing before equality branches to
0x4205321. The resulting key, value and child offsets are 712+8i,
64i and 808+8i. Eleven slots fit before the keys. Depth decrements
only on descent. The helper copies all 64 bytes at 0x4205328.

0x38becbb and 0x38bedde select zero instead of +8 for tag zero.
0x38bede0 projects +16, +48, that selection, +4 and tag. Both
callbacks sign extend words one and three, zero extend the others
and byte swap before charging the extra output bytes. See stores
0x38e149c..0x38e1528 and 0x38e45ce..0x38e465a.

## Implementation and comparison

src/evm/src/precompiles.rs integrates this path into dispatch_snapshot_read.
tests/position_snapshot.rs freezes the ABI bytes derived from those stores,
including signed minima, unsigned maxima, ignored poison bytes and tag
selection. Both widths exercise root and both child edges, exact gas,
one below and maximum. Every key byte is independently corrupted.

## Results and limitations

Assume initialized global state and well-formed immutable maps. Invalid
tags, impossible depth and truncated selected data are unavailable.
Miss/default construction, multi-account hashing and non-tree storage
remain external. No machine-code comparison, masks, registration or gate.
Next resolve the wrapped search through 0x455cb20.
