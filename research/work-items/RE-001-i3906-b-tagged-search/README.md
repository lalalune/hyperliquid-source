# RE-001 · Foundation tagged-key ring searches · Issue #3906

Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Three independent Rust alloc symbols match four complete upper `.text`
FDEs (3,018 bytes). All matches are raw. No calls, external data references,
LSDA pointers or normalized fields occur in the four functions. These
are dependency windows only. Full-scope foundation identity remains open.

| FDE start | Size | Row stride | Upper direct call observed |
| --- | ---: | ---: | --- |
| `0x45511c0` | 771 | 48 | — |
| `0x4558710` | 761 | 72 | — |
| `0x455bfa0` | 743 | 56 | `0x4209ac2` |
| `0x57fc380` | 743 | 56 | `0x4dd85e5` |

The observations extend [RE-015's duration search](../RE-015-spot-mark-callers-115/duration-search/README.md),
which proposed the 48-byte flat search. The probe compiles all three
layouts from the integrated comparator and tagged key using the pinned
allocator and ThinLTO. In every search, the outer byte orders scalar
keys before pairs. Scalars compare the selector at +1. Pairs compare
the unsigned word at +8 then the kind at +1. The enum names follow the
earlier price-key interpretation. Layout agreement leaves the original
nominal types, payload meanings and the application owners of the
other instantiations unresolved.

At `0x4209ac7` the caller branches on a miss before indexing the wrapped
ring with stride 56. At `0x4dd85ea` the other caller keeps the returned
index and tests a miss together with length at least 64. Neither caller
receives credit here. The two searches have identical complete bodies.
Redirecting the first call to the second body still fails the incoming
edge check. The tests also reject a corrupted symbol and changed FDEs.

## Reproduce

Run from the root with GNU binutils, rustc 1.95.0 and locked crates
available offline. The verifier reuses static ELF and disassembly checks
from [the ring search packet](../RE-001-i3906-b-ring-search/verify.py).
It reads only the two ELFs. The captured node and the compiled probe
are never executed. The stored hex is compiler output in 48, 56, 72
stride order. Rust alloc retains its MIT OR Apache-2.0 terms.

```sh
python3 -B research/work-items/RE-001-i3906-b-tagged-search/verify.py --rebuild
python3 -B -m unittest tests.test_foundation_b_tagged_search_115 -v
cargo test --manifest-path src/node115-base/Cargo.toml --offline --locked
python3 tools/byte_window_overlaps.py
```
