# RE-002 · Sequence operations in the residual collection probes

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [residual census](../RE-002-node115-sysroot-residual-census/)
has 275 non-tree records in the 22 split harnesses.
The [replay](rebuild.py) excludes 196 completed or reassigned
records. Thirteen harnesses contribute the remaining 79 FDEs,
including 21 slice sort sites and 15 VecDeque::insert_mut sites.
The original 46 rust-core and 33 rust-alloc registrations remain.

The verifier selects the original object, reference shape and
compiler section for each source. Twelve records have a second
definition of the same local symbol in a later codegen unit.
Both definitions must have identical raw bytes. The recorded
member supplies the actual relocations.

[Import placements](../RE-002-node115-sysroot-imports-link/)
account for 44 previous candidates and
[peer placements](../RE-002-node115-sysroot-peer-relocations/)
for another 34. The verifier reproduces these intermediate bodies,
rejected peer trials and difference positions. The median3_rec
body at 0x435e1a0 retains its original unlinked input.

The compiler bodies have 35,189 equal bytes and the registry
had 36,674. Direct placements give 36,561. The verifier compares
compiler callees against FDEs, then filters GOT choices by their
ELF relocation destinations. It tests multiple viable slots,
direct destinations and repeated literals and locations as
whole-function assignments. One digest per FDE matches over
618,099 trials. The [report](linked-comparison.json) tracks
all 576 fields, 1,670 rejected destinations and 37,370 rejected
bit mutations. All 37,370 bytes match without masks. Selection
uses target digests and leaves external callees, source type
identities and complete libraries outside this result.

## Offline replay

Use Rust 1.95.0, Linux x86-64, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Repeat with two independent output roots.
The [offline log](offline.log) contains both comparisons. Each
harness has a distinct crate prefix and the verifier selects
only that prefix in the shared dependency directory. Neither
the probes nor the captured node is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-sequences-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/mj.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc4_l1glue_f rsc4_glue2_a rsc6_nearhit_k rsc3_dynbox_b \
    rsc3_nestedmaps_c rsc6_enumvec_t rsc5_dequemap_rv3 rsc4_l1glue_rv2 \
    rsc4_l1glue_rv3 rsc3_strmaps_a rsc5_enumglue_e rsc4_nearev_db \
    rsc5_dequemap_n; do
  CARGO_TARGET_DIR="$tmp/sites" cargo +1.95.0 build --release --offline --locked -j 2 \
    --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
