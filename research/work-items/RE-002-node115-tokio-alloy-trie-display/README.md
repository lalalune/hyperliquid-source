# RE-002 · Alloy trie formatters, const-hex and GenesisAccount glue

The Linux x86-64 node #115 ELF at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [offline results](offline.log) cover 32 complete FDEs. The compiler
inputs agree on 7,916 of 8,847 bytes. All **8,847 linked bytes match**
without masks. These placements recover 584 raw mismatches over
`1d2cf93f2ba6009f2554fea33bfe0327f0343c5b`. All previous placements remain
in the evidence chains. [links.json](links.json) retains every original
and linked hash, relocation, comparison and negative result.

| Compiler match | Node starts | Length |
| --- | --- | ---: |
| LeafNodeRef and ExtensionNodeRef Debug | 0x1454060, 0x1454f90 | 284 |
| HashBuilderValueRef Debug | 0x1455360 | 212 |
| BranchNodeRef Debug | 0x1455990 | 477 |
| Vec from_iter and Debug | 0x1453d40, 0x1453ef0 | 303, 205 |
| String and reference Debug | 0x1453fc0, 0x1453fe0, 0x1454f50 | 20 |
| Display helpers | 0x14550b0, 0x14558f0 | 20, 19 |
| const-hex encode_inner | 0x143ad90, 0x144caa0, 0x1454c40, 0x4592620, 0x5860570, 0x5bd4bb0, 0x5bdba90, 0x5bde940 | 372 |
| const-hex encode_inner with overflow location | 0x14500d0, 0x1454dc0, 0x2a315b0, 0x4592490, 0x58603e0, 0x5bdb900 | 387 |
| const-hex encode_ssse3, two compiler layouts | 0x47358a0, 0x4ef75a0, 0x5bd6e90 | 319 |
| Pair drop compatible with (B256, GenesisAccount) | 0x5bcf010, 0x5bd4dc0 | 107 |
| Genesis probe Vec IntoIter drop | 0x5bd5080 | 274 |
| ProofRetainer::maybe_track_nontarget | 0x5bd62b0 | 240 |

## Inputs and placement

* Two independent Rust 1.95.0 ThinLTO builds of the [proofs graph](../RE-002-node115-tokio-alloy-trie-proofs/README.md)
  provide 28 sections. The graph uses alloy-trie 0.9.5 and const-hex
  1.14.0. Earlier 613, 398 and 364 byte formatters from a different
  graph failed to match these Branch, Leaf, Extension and Value FDEs.
  The other four placements use the pinned compiler models and bytes from
  [genesis-intoiter](../RE-002-i11389-p20-genesis-intoiter/README.md) and
  [revm-trie](../RE-002-i3929-p20-revm-trie/README.md).
  Their original target operand reports are excluded from placement.
* The [checker](check.py) scans the FDEs twice with all compiler relocation
  fields withheld. It checks every [layout anchor](anchors.json) against
  the native range and hash. The anchor census used
  `724f3d16415d4a506ae8443035b59711a1751aa5`. Prior labels describe
  possible matches. Several generic compiler methods share machine code.
  The DebugList helper uses the same address as the earlier DebugSet
  placement. The 0x1454020 table reference is consistent with the
  [TrieMask placement](../RE-002-node115-tokio-alloy-trie-encoders/README.md).
* Dynamic references and the compiler's 32-byte tables identify the two
  String/Nibbles table pairs and adjacent Vec table. Three Branch tables
  follow the unique branch.rs 160:77 source descriptor. Literal choices
  use neighboring rodata, alignment and pool order. The unique SLICE_MASKS
  literal in the fresh graph supplies the 2,080-byte mask address.
  The independent detector initialization FDE has one GOT destination in
  BSS. The six lib.rs 561:20 descriptors follow text order.
* The 14 encode_inner instances refer to 12 possible SSSE3 destinations
  from two compiler layouts. The ranks in the checker are explicit
  hypotheses based on observed layout. Nearest alone fails at 0x143ad90
  and the two 0x586 sites. The alternate links try those choices, other
  SSSE3 destinations, swapped literal and table choices and rotated
  location descriptors. All 77 substitutions fail, as do all 259
  displaced fields, 64 shifted ranges and 8,847 individual byte flips.
* A GNU as projection retains compiler bytes and original ELF64 RELA
  fields. Rust-lld 22.1.2 resolves the assigned direct, PLT and GOT
  references. The target supplies the comparison and placement context.
  No node instructions enter the link. These conditional matches leave
  source identity, concrete generic types, original crate versions,
  graph and complete linked dependencies unresolved.

## Offline replay

Use Rust 1.95.0, a populated offline Cargo cache, GNU as, a Linux C
toolchain and Python with assertions, pyelftools and Capstone. The
[roots checker](../RE-002-node115-tokio-alloy-trie-roots/check.py)
and its pinned imports supply the ELF readers and linker. The recorded
compiler models remain reproducible under the two upstream packets above.
From the repository root run the following.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-display
h=research/work-items/RE-002-i3929-p01-alloy-trie-update/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-display.XXXXXXXX")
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
