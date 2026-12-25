# RE-002 · Alloy transaction encoders and trie helpers

Linux x86-64 node #115 at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The twenty FDEs below agree on **16,789 / 16,789 bytes** at the observed
layout, including all 132 compiler fields. This adds 404 raw-equal bytes
to the previous placements at `a36dd65e75a1e806415596d785c67d3a2c53ac6b`.
Eight of the twenty already had partial links.

| Rust probe | Start(s) | Bytes per body |
| --- | --- | ---: |
| TxEip7702 field encoder and length | 0x1428460, 0x1428d10 | 2,212 and 931 |
| TxEip4844 field encoder and length | 0x142aee0, 0x142b800 | 2,334 and 989 |
| TxEip1559 field encoder and length | 0x142d420, 0x142dc20 | 2,036 and 784 |
| TxEip2930 field encoder and length | 0x142faa0, 0x14301f0 | 1,860 and 704 |
| TxLegacy signed encoder and fields length | 0x14323d0, 0x14328c0 | 720 and 353 |
| SignedAuthorization::fields_len and encode | 0x143b2e0, 0x143cf80 | 441 and 391 |
| HashBuilder::log_key_value | 0x141fb40, 0x14417f0, 0x5bc6930 | 609 |
| alloy-primitives keccak256_impl and Log::encode | 0x144fe30, 0x14505e0 | 338 and 656 |
| TrieMask Debug formatter | 0x1454020 | 51 |
| nybbles invalid-index and invalid-slice panics | 0x5baacc0, 0x5baad10 | 76 and 86 |

The [four-unit block-roots build](../RE-002-node115-tokio-alloy-trie-roots/README.md)
reproduces the three [earlier encoders](../RE-002-i3929-p01-alloy-consensus-rlp/README.md)
and the [EIP-2930 encoder](../RE-002-node115-tokio-alloy-2930/README.md).
The [original compiler sections](input.bin) agree on 16,293 bytes,
including all 16,261 outside relocation fields. [links.json](links.json)
records field offsets, placements, controls and individual SHA-256 values.
[linked.bin](linked.bin) contains unmasked rust-lld output.

## Evidence and limits

* The four-unit graph with alloy-eip2930 0.2.4 emits a panic location
  at src/lib.rs line 19, column 68. There is no matching location in
  the target. The [independent compiler reports](../RE-002-node115-tokio-alloy-2930/local.json)
  record line 15, column 68 for 0.2.3. The checker verifies that all eight
  typed methods have identical bytes and field layouts in the two earlier
  graphs and in this one. It uses the earlier graph's location explicitly.
  No credit is taken for matching the 0.2.4 data or for a single original
  crate graph. The four 0.2.3 candidates and repeated alloy-rlp locations
  are selected by the first corresponding descriptor following the typed
  transaction's own source location.
* The checker withholds all fields as 00 and ff in separate scans of
  equal-size FDEs. The four log_key_value copies include the already
  linked block-root group. For each other group, a panic descriptor
  locates adjacent compiler tables. The two adjacent literals locate the
  associated text. The nearest compatible Display helper to each group's
  keccak256 supplies that reference. The TrieMask specialization uses the
  candidate nearest the independently anchored track_branch function.
* The two Ruint helpers have distinct [registered locations](anchors.json).
  The authorization encoder takes the local copy, the legacy encoder
  takes the primitive crate copy. A repeated nybbles panic text uses the
  occurrence nearest the unique SLICE_MASKS constant. The invalid-index
  panic chooses the earlier of two Display GOT entries.
* Controls reject 48 alternate bindings, including swapped Ruint helpers,
  rotated logging records and the other Display slot. Displacing all 132
  fields by eight fails at every one. Both one-byte boundary shifts and
  every one-byte bit flip are rejected. These are layout-dependent links
  informed by earlier target observations. They establish neither original
  source identity nor complete callee, data, or full-ELF reconstruction.

## Offline replay

Use the same Linux tools, Rust 1.95.0 and populated Cargo cache as the
block-roots packet. The [offline log](offline.log) records independent
compilations. No captured binary, generated probe or linked file is run.
The included license files preserve upstream terms.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-encoders
h=research/work-items/RE-002-alloy-block-roots/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-encoders.XXXXXXXX")
for n in first second
do
    cp -a "$h" "$out/$n"
    CFLAGS=-g0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/$n-target" \
        cargo +1.95.0 rustc --manifest-path "$out/$n/Cargo.toml" \
        -j2 --locked --offline --release --bin hl_tr_probe -- \
        -C save-temps -Ccodegen-units=4
    python3 -B "$p/check.py" "$out/$n-target/release/deps" "$out/$n-link"
done
cmp "$out/first-link/placed/normal" "$out/second-link/placed/normal"
```

Only final LLVM numeric suffixes are removed from the JSON presentation
after the checks. The raw-symbol reports remain in each replay directory.
