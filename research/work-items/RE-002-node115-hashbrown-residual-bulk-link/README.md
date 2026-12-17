# RE-002 · BTreeMap bulk construction and iterator cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [residual census](../RE-002-node115-sysroot-residual-census/)
includes 66 DedupSortedIter-related intervals across the same
harnesses as the split work. The [replay](rebuild.py) excludes
30 completed or reassigned sites at the pinned registry.
Ten harnesses contribute the remaining 36 existing IDs.

| Family | Dependency | FDEs | Final equal bytes |
| --- | --- | ---: | ---: |
| NodeRef::bulk_push | rust-alloc | 22 | 51,457 |
| drop_in_place of DedupSortedIter | rust-core | 14 | 1,381 |
| Total | | 36 | 52,838 |

The replay requires each compiler member to reproduce the original
body and its relocation layout. It reconstructs all 18 previous
[import candidates](../RE-002-node115-sysroot-imports-link/)
and 18 [peer candidates](../RE-002-node115-sysroot-peer-relocations/),
including rejected trials and previous mismatch lists.
The registered candidates had 52,272 equal bytes.

The compiler bodies start at 50,035 equal bytes. The 494 direct
placements bring that to 52,007. For repeated assertions such as
`assertion failed: old_left_len >= count`, the verifier searches
for the complete compiler string and groups repeated literals by
proximity. It checks source paths, lines and columns separately.
Repeated direct function references to one symbol must agree.

The [comparison](linked-comparison.json) records trial sequence
digests over 1,114,561 complete placements and one winning assignment
per FDE. All 716 fields are resolved. The final comparison uses no
masks and rejects 2,586 alternative destinations and 52,838 bit
mutations. Selection uses target digests and leaves private types,
external callees and full library identity outside this result.

## Offline replay

Use Rust 1.95.0, Linux x86-64, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Repeat with two independent output roots.
The [offline log](offline.log) contains both comparisons. Each
harness has a distinct crate prefix and the verifier selects
only that prefix in the shared dependency directory. Neither
the probes nor the captured node is executed.

```sh
set -eu
packet=research/work-items/RE-002-node115-hashbrown-residual-bulk-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/mb.XXXXXXXX")
base=3dda065c3960161871f02ff6ff5e69ba3f8e4ad2
git show "$base:research/byte-windows.json" >"$tmp/registry.json"
p=research/work-items/RE-002-node115-sysroot-residual-census
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for name in rsc2_a2_mx rsc3_dynbox_b rsc6_enumvec_t rsc5_dequemap_rv3 \
    rsc3_nestedmaps_c rsc4_l1glue_rv2 rsc4_glue2_a rsc4_l1glue_f \
    rsc4_l1glue_rv3 rsc5_enumglue_e; do
  CARGO_TARGET_DIR="$tmp/sites" cargo +1.95.0 build --release --offline --locked -j 2 \
    --target x86_64-unknown-linux-gnu --manifest-path "$p/harnesses/$name/Cargo.toml"
done
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```
