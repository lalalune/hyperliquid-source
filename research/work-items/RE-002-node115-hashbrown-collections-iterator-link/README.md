# RE-002 · B-tree FromIterator callers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All 225 rust-alloc callers in the [field study](../RE-002-node115-btree-iterator-fields/)
had outstanding references. The [replay](rebuild.py) rebuilds those
sections from the original Wave 12 harness, regenerates the earlier
partial results and 202 rejected predictions, and verifies their bytes
and mismatch positions. The new joint placement retains every previously
confirmed binding. It gains 2,601 equal bytes across 732 remaining fields.

| Stage | Equal bytes out of 85,563 |
| --- | ---: |
| Fresh compiler sections | 77,876 |
| Runtime anchors only | 82,113 |
| Prior registration | 82,962 |
| Complete caller placement | 85,563 |

## Candidate sets

The measured callers are excluded from the helper search.
The verifier starts with all compiler-compatible aliases and the
previous nearest or adjacent GOT prediction when available. Each
alternative comes from a registered family, a dynamic pointer to a
registered driftsort wrapper, or the following outside FDE checks.
A registered method's extent and target digest must agree.
A neighbor must share a prefix with a registered exemplar.
The radius counts positions in the sorted table of FDEs.

| Role | Registered | Neighbors | Radius | Further neighbor checks |
| --- | ---: | ---: | ---: | --- |
| B-tree bulk push | 355 | 274 | 8 | 1,000–5,000 bytes, malloc or allocation error |
| Vec specialization | 500 | 720 | 16 | 128–900 bytes, malloc or unwind |
| Vec cleanup | 5,950 | 6,368 | 8 | 80–320 bytes, sdallocx |
| Insertion sort | 394 | 92 | 8 | Initial LEA and compare |
| Bulk build | 17 | 0 | — | Registered family or compiler variants |
| Driftsort GOT | 681 | 0 | — | Resolver and previous adjacent slots |

Of 2,040 fields, 1,063 come from fixed external anchors. The remaining
977 include 496 compiler-compatible helpers, 431 registered family
members and 50 neighbor references in 35 callers. Neighbor checks
supply plausible addresses only. No additional helper implementation
or original generic argument is established.

## Comparing complete assignments

Every candidate list is frozen before scoring. An earlier nearest
or adjacent proposal takes precedence, followed by compiler aliases,
registered helpers and neighbors, ordered by distance then address.
References to one symbol in a caller change together. The baseline
uses the first complete combination. No baseline matches.

For each symbol in turn, the verifier measures the Hamming distance
between the entire unmasked trial and the entire target caller while
holding the other symbols at baseline. Compiler displacement fields
are disjoint. Changing one symbol therefore changes the total bit
distance by the same amount regardless of the other symbols. The sum
of the unique per-symbol minima, subtracting the duplicated baseline
contributions, is the joint minimum. It must be zero. Each combined
winner then passes full SHA-256 and byte comparison.

The [report](linked-comparison.json) records 970 symbol groups and
1,563,300 single-group trials. Candidate and score sequences are
committed by SHA-256 over little-endian u64 addresses and u32 scores.
It records each Cartesian product size and losing count separately.
The joint alternatives are accounted for algebraically. They were
not each materialized. No measured operand supplies a candidate.

All 225 results are target-selected. The verifier rejects 3,016
wrong displacements and 85,563 one-bit changes. These matches cover
the named callers only. The full link and unwind sections remain open.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collections-iterator-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/ci.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
earlier=436dd4fca31adf9cc542aa64d27915b718d9f69f
git show "$earlier:research/byte-windows.json" >"$tmp/previous.json"
p=research/work-items/RE-002-node115-collections-monomorph-census/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$tmp" cargo +1.95.0 build -j 3 \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/Cargo.toml"
deps="$tmp/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$deps" "$tmp/previous.json"
```
