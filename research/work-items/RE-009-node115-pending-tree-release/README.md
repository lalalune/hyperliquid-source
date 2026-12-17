# RE-009 · Releasing the pending database tree

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with local storage work.
This offline probe tests how the six database constructors release their
optional trees on failure. No captured program runs.

## Evidence

The [constructor comparison](../RE-009-node115-db-router-construction/README.md)
retains its original negative results. A fixture building empty routes
produced two different instruction orders at +67 and +500. Both of the
new builds exercise insertion, replacement and release, and retain both
bare and optional forms of the tree. All five complete tree destructors
now agree, including those two regions, without an instruction-order mask.
This establishes a reproducible build context for the drops. The precise
compiler optimization responsible for the change is unknown.

| Router call site | Drop | Entry stride | Leaf bytes | Raw equal of 849 |
| --- | --- | ---: | ---: | ---: |
| 0x3d4cbcd | 0x3934540 | 48 | 544 | 825 |
| 0x3d4cfed | 0x392e6b0 | 36 | 408 | 825 |
| 0x3d4d40d | 0x392dd50 | 72 | 808 | 825 |
| 0x57c5cdd and 0x57c651d | 0x524a160 | 48 | 544 | 826 |
| 0x57c60fd | 0x5246b60 | 32 | 368 | 826 |

Each call is at router +0x40d. The verifier checks the landing pads
through the earlier six-router trace, reads leaf size and count offsets,
and follows the direct call from each compiled optional drop to the
corresponding live BTreeMap drop. The six signed four-byte relocation
fields in each drop bind four deallocator references, one panic source
location and one unwrap failure. The panic data names
library/alloc/src/collections/btree/navigate.rs at line 600 column 48.
Each byte position is flipped in turn and must fail comparison or binding.
The 32-byte entry case already belongs to the RE-002 Rust vendor wave 5
census. Four new Rust alloc bodies add 3,396 dependency bytes.

The [caller trace](../RE-009-node115-db-router-callers/README.md) shows
that the six specific EVM selectors produce absent trees. Present trees
here are synthetic controls for the generic cleanup. The u32 arrays
witness combined widths only. Key and value types, populated node data,
the six constructor bodies and full storage identity remain open.

## Reproduce

Change types: non-ui

Run at the repository root with Rust 1.95.0 and the locked crates cached.

```sh
p=research/work-items/RE-009-node115-pending-tree-release
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Two build directories](validation.txt) exercised absent, empty, one,
eleven, twelve and 1,024 entries for each stride. Rust used ThinLTO and
overflow checks. [Comparison records](records.json) preserve raw target
bytes and offsets into rebuilt.hex. Exception metadata, linked addresses
and whole-ELF identity are outside this comparison.
