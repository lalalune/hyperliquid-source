# RE-002 · BTreeMap split calls with repeated cleanup symbols

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

After the [first three harnesses](../RE-002-node115-hashbrown-residual-splits-link/),
19 additional [sysroot harnesses](../RE-002-node115-sysroot-residual-census/)
have 36 open insert_recursing FDEs under their original rust-alloc
IDs. Seven other intervals are already complete or assigned
elsewhere and receive no credit.

An individual cleanup symbol can occur six or seven times.
The closest compatible FDE is insufficient for some calls.
The [replay](rebuild.py) checks every combination of
compatible code destinations, requiring one address per
compiler symbol. For each data class a candidate base
determines the nearest compatible copies of related literals
or locations. All file names, lines, columns and literal
bytes must agree. The [report](linked-comparison.json)
records each variable in product order, available destinations,
winning index and SHA-256 of the concatenated raw SHA-256
digests of all whole-body trials. Prefix hashing reuses only
the bytes before the first variable field.

Across 796,620 trials, each FDE has exactly one complete
match. Search depends on target hashes. No measured
displacement is copied into the candidate. The original
24 [import placements](../RE-002-node115-sysroot-imports-link/)
and 12 [peer placements](../RE-002-node115-sysroot-peer-relocations/)
are independently reconstructed, including the retained
bytes, rejected candidates and difference offsets.

| Stage | Equal bytes out of 154,407 |
| --- | ---: |
| Compiler | 146,354 |
| Previous registry | 152,185 |
| Direct placements | 151,786 |
| Complete placement | 154,407 |

The final comparison places all 2,023 fields and rejects
14,305 other destinations and 154,407 one-bit changes. No
masks are used for final equality. This covers the measured
Rust methods only. It does not resolve nominal type identity
or establish complete equivalence of the callees.

## Offline replay

Use Rust 1.95.0, Linux x86-64, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Repeat with two independent output roots.
The [offline log](offline.log) contains both comparisons. Each
harness has a distinct crate prefix and the verifier selects
only that prefix in the shared dependency directory. Neither
the probes nor the captured node is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-cleanup-splits-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/residual-splits.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc6_l1deque_e rsc3_dynbox_b rsc5_dequemap_rv3 rsc4_l1glue_f \
    rsc3_strmaps_a rsc5_enumglue_g rsc4_l1glue_rv2 rsc6_enumvec_t \
    rsc4_l1glue_rv3 rsc5_kvnode_rv2 rsc4_glue2_a rsc5_enumglue_e \
    rsc6_nearhit_k rsc2_a1_ins2 rsc5_dequemap_n rsc4_nearev_db \
    rsc4_l1glue_rv1 rsc3_btdrops_a rsc2_a2_mx; do
  CARGO_TARGET_DIR="$tmp/sites" cargo +1.95.0 build --release --offline --locked -j 2 \
    --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
