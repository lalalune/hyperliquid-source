# RE-002 · Vec conversions and the byte writer

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

This [replay](rebuild.py) checks 213 Vec::from_iter specializations
and the Vec<u8> Write::write_all method at 0x5ca8b10. All 214 are
registered under rust-alloc. The pinned Wave 12 registry excludes
266 other completed or reassigned rows. The replay rebuilds all
compiler sections, checks their original relocation geometry and
verifies every earlier [peer proposal](../RE-002-node115-collections-peer-relocations/)
for the 165 partially placed callers. It retains those rejected
trial bytes and mismatch positions in the original archive and checks
them against the reconstructed proposals. The other 49 callers
entered the registry unlinked.

| Stage | Equal bytes out of 77,229 |
| --- | ---: |
| Fresh compiler sections | 70,731 |
| Prior registration | 74,235 |
| Common references only | 74,643 |
| All caller fields placed | 77,229 |

## Helper proposals

The verifier checks the target extent and digest of each registered
outside helper. It uses 49 reserve methods, 287 vector iterator
destructors and 2,471 Vec drop helpers. It also checks nearby FDEs
up to 16 entries away from an exemplar. These candidates must span
64–512 bytes, share an initial eight bytes for iterator drop or five
bytes for cleanup with a registered example, and contain an actual
call or tail jump through the identified sdallocx slot. The
[comparison](linked-comparison.json) retains the 698 iterator and
8,958 cleanup candidates and the observed release sites. All measured
callers stay outside these pools.

The 1,068 fixed fields refer to runtime slots and the unwind stub.
There are 214 reserve references, 349 iterator drop references and
212 cleanup references. Among them 314 references in 138 callers
use a neighboring body. The neighbor criteria support a placement
trial only. Helper implementation and original generic arguments
remain unverified.

## Whole-body controls

Each list is ordered by registered membership, then distance and
address. The first assignment succeeds for two callers. The other
212 are target-selected. The [same joint distance check](../RE-002-node115-hashbrown-collections-iterator-link/)
scores 2,642,254 unmasked whole-body trials across 638 groups.
Repeated references to a symbol move together. All lists are fixed
before scoring. The [report](linked-comparison.json) retains the
per-axis candidate and score hashes, losing counts and baseline
distance. Cartesian alternatives are accounted for by disjoint
field contributions. Each winner is checked against the complete
target bytes and SHA-256.

The replay verifies all 1,843 placements and rejects 2,618 wrong
destinations and 77,229 one-bit changes. This covers the caller
bodies only. It does not verify whole-object equality or the full link.

## Offline replay

Use Linux x86-64, Rust 1.95.0, GCC, GNU objdump, Python 3.14,
pyelftools 0.33 and Capstone 5.0.7. The [log](offline.log)
contains two runs from separate clean builds. No captured binary
or probe is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-collections-vec-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/cv.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-collections-monomorph-census/harness
RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$tmp" cargo +1.95.0 build -j 3 \
    --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$p/Cargo.toml"
deps="$tmp/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$deps"
```
