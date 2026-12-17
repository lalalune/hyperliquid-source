# RE-002. Tree result and deduplicating iterator destruction

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Rust probe](rows.rs) uses the
[Wave 3 harness](../RE-002-node115-thinlto-wave3-census/w3_matrix/)
with rmp-serde 1.3.0, serde_json 1.0.154 and tikv-jemallocator 0.6.0.
All 25 complete FDEs agree with compiler STT_FUNC sections outside
107 four-byte relocation fields, which remain unplaced in the
[compiler bytes](bodies.bin). The raw result is 2,813/3,181. No
complete function matches byte for byte.

| Compatible drop family | FDEs | Raw matches | Matches outside fields |
| --- | ---: | ---: | ---: |
| Result over a tree and an rmp-serde decode error, 71 bytes | 13 | 743/923 | 715/715 |
| Result with inlined consuming iteration, 187 bytes | 5 | 866/935 | 855/855 |
| DedupSortedIter with a tree payload, 189 bytes | 7 | 1,204/1,323 | 1,183/1,183 |

The [first census](../RE-002-i3929-harness-same-extent-census/) and
[Wave 2](../RE-002-i3929-harness-same-extent-wave2/) supplied 24
prior negatives. Their raw score rises from 2,559 to 2,641 over
2,992 bytes. The prior candidates and their original attribution
remain available. The additional 0x4c30590..0x4c3064d FDE matches
172/189 raw bytes including 169/169 outside the five compiler fields.
It has a direct caller at 0x4d0eb8e in 0x4d0e240. We exclude 57
already covered siblings.

## Evidence and controls

* Retaining a separate std::io::Error destructor gives an
  `add rdi,8` before the error branch to 0x3025e80. Omitting the
  retention leaves differences at 41 and 42 or at 101 and 102.
  At 0x300ce80 the seven local jump table entries target relative
  positions 40, 40, 70, 70, 70, 49 and 49. At 0x300c4f0 the
  corresponding offsets are 100, 100, 186, 186, 186, 109 and 109.
  The [replay](rebuild.py) checks all 126 local branch destinations
  against the compiler's jump table relocations. No target operand
  is copied into a compiler section.
* The iterator probes vary tuple layout and the number of enum
  variants. The 0x1c586b0 variant drops the vector iterator at
  receiver offset 64 and tests a four-byte tag. The 0x1c5ae90
  and 0x1c5bc50 variants use offset 32 and one-byte tags, with
  upper bounds 22 and 4 respectively. The replay checks the
  native call and unwind paths, matching exception table bytes
  where present. Several source types compile identically. The
  exact key and value types, source versions and external helper
  identities remain unproven.
* The [candidate archive](candidates.bin) retains all 56 compiler
  sections from two variants. [Records](records.json) cover 12,636
  same-extent comparisons, all 332 scores at selected sites, original
  negatives and 61 decoded incoming branches. Controls flip one bit
  in each byte and remove each field individually. The node and
  probe executables were never run.

## Reproduction

The [offline log](offline.log) records two independent release roots.
The RMP and JSON archives differ in lib.rmeta. The replay checks the
SHA-256 of all object members in archive order separately from metadata.
Both roots produced identical selected bodies, candidate sections and
records. Use Python 3.14, pyelftools 0.33, capstone 5.0.7, GNU ar and
rustc 1.95.0 on Linux x86-64.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-tree-results-qualified
m=research/work-items/RE-002-node115-thinlto-wave3-census/w3_matrix/Cargo.toml
(cd "$d" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for run in one two; do
    root=$(mktemp -d "$PWD/work/tree-results-$run.XXXXXXXX")
    RUSTFLAGS="-C save-temps" CARGO_TARGET_DIR="$root/target" \
      cargo +1.95.0 build --locked --offline --release \
      --target x86_64-unknown-linux-gnu --manifest-path "$m"
    python3 -B "$d/rebuild.py" "$root/target" "$root/probe"
done
```
