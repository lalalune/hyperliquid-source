# RE-002 · Alloy proof retention and tracking

The Linux x86-64 node #115 ELF at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [offline replay](offline.log) compares 21 complete FDEs. All **18,516
bytes** of the linked sections agree without masks, including 346
compiler relocation fields. Two rows already matched before this work.
The remaining 19 rows cover **17,899 bytes** and add 1,203 raw-equal
bytes over their previous placements at
`3d386f0c245988fb4fcdc1f8767adf216e16728d`. The earlier partial link
at `0x5bd59c0` accounted for all but two bytes of that FDE.

| Rust method | Starts | Bytes per body | Fields per body |
| --- | --- | ---: | ---: |
| ProofRetainer::retain_unchecked | 0x1433770, 0x1447e00, 0x4315280, 0x5bd5680 | 825 | 19 |
| ProofRetainer::retain_leaf_proof | 0x1433ab0, 0x1448140 (existing), 0x5bd59c0 | 399 | 9 |
| ProofRetainer::retain_branch_proof | 0x1433c40, 0x14482d0, 0x5bd5b50 | 1,883 | 33 |
| ProofRetainer::retain_extension_proof | 0x1434480, 0x1448b10, 0x5bd63a0 | 1,675 | 31 |
| ProofRetainer::maybe_track_nontarget | 0x14343a0, 0x1448a30 (existing) | 218 | 3 |
| AddedRemovedKeysTracking::track_branch | 0x1454780 | 585 | 16 |
| AddedRemovedKeysTracking::track_nontarget | 0x14549d0 | 587 | 16 |
| AddedRemovedKeys::is_prefix_added | 0x1455b70 | 262 | 1 |
| AddedRemovedKeys::get_removed_mask | 0x1455c80 | 418 | 2 |
| hashbrown HashMap::insert | 0x1454470 | 771 | 6 |
| nybbles Nibbles::ends_with | 0x5baad70 | 286 | 4 |

The [HashBuilder probe](../RE-002-i3929-p01-alloy-trie-update/harness)
with its original lock emitted a 965-byte retain_unchecked with 22
fields and no qualifying FDE. Selecting const-hex 1.14.0, as in the
[retained-proof experiment](../RE-002-i3929-elf-retained-proof/build.sh),
gives an 825-byte method calling encode_inner and reproduces the related
proof bodies in the same build. Cargo already selected bytes 1.11.1.
The [unlinked compiler sections](input.bin) agree at 17,242 bytes, all
17,132 outside the fields and 110 within. [links.json](links.json)
records the raw differences, alternatives and full output digests.

## Placement and limits

* The checker independently scans equal-size FDEs with all compiler
  operands withheld as 00 and ff. It groups methods by nearest compatible
  retain_unchecked and selects the nearest of eight compatible encode_inner
  helpers. The fourth group includes only retain_unchecked in this packet.
* Three groups have a 136-byte string run and 264-byte descriptor and
  vtable run in compiler order. Three source locations per group agree by
  crate-relative path, line and column. The remaining group shares data
  with other methods. It has the one additional matching source location
  and Retaining proof literal. The nearest matching FieldSet text, tracing
  Arguments and String vtables select those references. Of eleven possible
  DebugValue tables between the Arguments table and panic location, the
  first agrees with the link. The last fails the negative control. This
  placement does not resolve the generic type from the table alone.
* Tracking events use adjacent literals and two independent panic
  descriptors. The checker verifies five tracing callsites via reciprocal
  metadata references, source suffixes, literal names, and fixed headers.
  The pinned [HTTP evidence](../RE-002-i3929-elf-http-stack-locations/check.py)
  supplies MAX_LEVEL. Three bytes vtables are located by complete ordered
  runs of five dynamic references to [anchored FDEs](anchors.json).
* One insert vector has three 16-byte-aligned copies. The first agrees
  and the second fails. The 448-byte tracing dispatcher matches the size
  of the emitted helper. Binding the 650-byte alternative left offsets
  653 and 654 different in the first retain_unchecked. The alternative
  link retains this failure and also tests rotated data pools. The
  checker rejects 71 such substitutions, all 346 fields displaced by
  eight, both one-byte start shifts for each FDE and every single-byte
  flip. [linked.bin](linked.bin) contains the normal rust-lld output.

These placements use the observed ELF layout and previous observations
to choose among alternatives. No target instructions are linker inputs.
Matching the references does not recover all pointed-to code or data.
The larger maybe_track_nontarget specializations at 0x43155c0 and
0x5bd62b0, original crate versions, original Cargo graph and full ELF
equivalence remain unresolved. No completion gate changes.

## Offline replay

Use a populated offline Cargo cache for the pinned graph, Rust 1.95.0,
GNU as, a Linux C toolchain, Python with assertions, pyelftools and
Capstone. The [checker](check.py) imports the pinned
[update experiment](../RE-002-node115-tokio-alloy-trie-update/check.py)
and its earlier compiler and linker readers. From the repository root run
the following.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-proofs
h=research/work-items/RE-002-i3929-p01-alloy-trie-update/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-proofs.XXXXXXXX")
for k in first second
do
    cp -a "$h" "$out/$k"
    cargo +1.95.0 update --offline -p const-hex --precise 1.14.0 \
        --manifest-path "$out/$k/Cargo.toml"
    echo "7b1be2529a0a09d4c4a3f75ed63ff3768122aa7653db140312aa06f97916ab07  $out/$k/Cargo.lock" | sha256sum -c -
    CFLAGS=-g0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/$k-target" \
        RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j2 --release --locked --offline \
        --manifest-path "$out/$k/Cargo.toml"
    python3 -B "$p/check.py" "$out/$k-target/release/deps" "$out/$k-link"
done
cmp "$out/first-link/placed/normal" "$out/second-link/placed/normal"
```

The replay preserves the full symbols in raw-symbols.json. Only terminal
LLVM numeric suffixes are stripped for presentation in links.json after
comparison. Both independent builds agreed on the complete ELF produced
by the projection and the raw symbol report. No captured binary, probe or
linked output was executed. The included license files preserve upstream terms.
