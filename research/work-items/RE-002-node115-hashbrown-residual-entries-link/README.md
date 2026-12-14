# RE-002 · BTreeMap vacant entry insertion

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [residual census](../RE-002-node115-sysroot-residual-census/)
retains 69 VacantEntry::insert_entry interval records in the same
22 harnesses used for the earlier recursive split comparisons.
The [replay](rebuild.py) excludes 21 completed or reassigned
intervals at the pinned registry and checks the remaining 48
rust-alloc FDEs. Sixteen harnesses contribute to this packet.

The unlinked compiler bodies have 16,223 equal bytes. The registry
had 17,270. The verifier reconstructs all 34 earlier
[import candidates](../RE-002-node115-sysroot-imports-link/)
and 14 [peer candidates](../RE-002-node115-sysroot-peer-relocations/),
including rejected peer bodies and previous difference offsets.
The original window IDs and layout-level attribution remain.

Direct placement of 299 fields gives 17,414 equal bytes. The
[whole-body search](../RE-002-node115-hashbrown-residual-cleanup-splits-link/)
then varies the 48 source locations and 82 call displacements
while enforcing a single destination for each repeated symbol
within an interval. Across the 48 intervals, 971,069 complete
trials each feed a sequence digest. Each FDE has exactly one
matching placement, including one with 650,848 trials.

The [comparison](linked-comparison.json) links all 429 fields
and matches 17,930 bytes without masks. It rejects 2,074 wrong
destinations and 17,930 bit mutations. The selection uses target
digests. Separate helpers, private types and the rest of each
library remain outside this result.

## Offline replay

Use Rust 1.95.0, Linux x86-64, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Repeat with two independent output roots.
The [offline log](offline.log) contains both comparisons. Each
harness has a distinct crate prefix and the verifier selects
only that prefix in the shared dependency directory. Neither
the probes nor the captured node is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-entries-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/mv.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc4_btnode_a rsc2_a1_ins rsc3_dynbox_b rsc4_l1glue_f \
    rsc3_nestedmaps_c rsc3_strmaps_a rsc6_enumvec_t rsc4_glue2_a \
    rsc4_l1glue_rv2 rsc4_l1glue_rv3 rsc5_kvnode_rv2 rsc5_enumglue_e \
    rsc4_nearev_db rsc5_dequemap_n rsc6_nearhit_k rsc2_a1_ins2; do
  where=sites
  if [ "$name" = rsc4_btnode_a ]; then where=$name; fi
  CARGO_TARGET_DIR="$tmp/$where" cargo +1.95.0 build --release --offline --locked -j 2 \
    --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
