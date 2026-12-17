# RE-002 · Tree navigation, removal and cloning

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [replay](rebuild.py) covers the remaining BTreeMap and
BTreeSet methods from the [residual census](../RE-002-node115-sysroot-residual-census/)
in the 22 split harnesses. It keeps 29 rust-alloc and six rust-core
IDs. Ten previously completed or reassigned sites are excluded.
Eleven harnesses supply these 35 intervals.

| find_leaf_edges_spanning_range | Dispatch data | Branch destinations |
| --- | --- | ---: |
| 0x1d67720 | 0x5cd3f4 | 16 |
| 0x35c14a0 | 0x797cac | 16 |
| 0x4d3a440 | 0x913084 | 16 |

Each compiler table consists of four groups of four signed words.
The verifier scans aligned read-only data for the first compiler
PC32 equation, solves every relocation against the section start
and checks all 64 bytes. Every destination relative to its own
group reaches a compiler instruction boundary. Mutating one bit
per entry fails in all 48 cases. The 192 table bytes support the
36 navigation references and receive no separate code credit.

For the 1,220-byte clones at 0x3924e00 and 0x392aad0 the verifier
uses compatible registered Wave 12 helper bodies within 1 MiB.
For the two cleanup symbols with 175 candidates each, it further
requires previously exact helper registrations. The three surviving
candidates per symbol are varied independently. Source location
copies in map.rs and node.rs use separate proximity anchors.
Each clone has 476,928 complete trials. Both select 0x391c6a0,
0x38fdf30, 0x3935f50 and 0x38f1120 as direct callees.

The compiler bodies have 27,573 equal bytes. The registry had
28,507. All 24 [import placements](../RE-002-node115-sysroot-imports-link/),
seven [peer placements](../RE-002-node115-sysroot-peer-relocations/)
and their rejected trials are reconstructed. Four entries retain
their original raw census input. Direct placement gives 28,716
equal bytes. The [comparison](linked-comparison.json) tests
1,255,812 complete placements with one matching digest per FDE.
All 472 fields resolve. All 29,408 code bytes match unmasked,
and 1,641 redirects and 29,408 bit flips fail. Selection uses
target digests within these candidate sets. Separate helper bodies,
private types and whole-library identity remain outside this result.

## Offline replay

Use Rust 1.95.0, Linux x86-64, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Repeat with two independent output roots.
The [offline log](offline.log) contains both comparisons. Each
harness has a distinct crate prefix and the verifier selects
only that prefix in the shared dependency directory. Neither
the probes nor the captured node is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-navigation-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/mn.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc4_nearev_db rsc4_btnode_a rsc3_dynbox_b rsc6_nearhit_k \
    rsc4_l1glue_rv3 rsc5_kvnode_rv2 rsc2_a1_ins rsc4_glue2_a \
    rsc4_l1glue_f rsc2_a2_mx rsc3_btdrops_a; do
  where=sites
  if [ "$name" = rsc4_btnode_a ]; then where=$name; fi
  CARGO_TARGET_DIR="$tmp/$where" cargo +1.95.0 build --release --offline --locked -j 2 \
    --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
