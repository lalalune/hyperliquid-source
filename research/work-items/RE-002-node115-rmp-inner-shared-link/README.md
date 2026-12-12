# RE-002 · Shared fields in MessagePack any_inner dispatch

This is a **partial** comparison of 867 original FDEs on Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The [partial archive](partial-code.bin) leaves all unplaced compiler fields at their original zero values. The [report](partial-comparison.json) retains each caller ID, offset, length, before and after counts, source, partial and target hashes, source template and remaining field offsets. There are no new FDE claims in this packet.

| Comparison | Equal bytes | Unequal bytes |
| --- | ---: | ---: |
| Compiled sections before placement | 1,661,003 | 121,808 |
| With earlier switch-table references | 1,667,928 | 114,883 |
| With shared fields and direct recursion | 1,737,273 | 45,538 |

Of 1,782,811 bytes, **69,345 additional bytes** compare equal beyond the [existing switch proof](../RE-002-node115-rmp-tables-link/README.md). Of 31,804 relocation fields, 1,734 are those original switch references, 17,365 receive new placements and 12,705 remain unplaced. They include visitor-specific calls, numeric decoder references and cleanup routines. Three recursive 1,553-byte callers each retain just one four-byte numeric decoder field.

## Independent placement

The three [any-inner](../RE-002-node115-rmp-serde-any-inner-census/), [standard visitor](../RE-002-node115-rmp-serde-std-visitors-census/) and [JSON](../RE-002-node115-rmp-serde-json-monomorph-census/) harnesses produce the 26 original source templates using their locked published crates. The replay verifies the target digest, signed artifact's FDE ends, source hashes and relocation shapes before linking. It also verifies the earlier placement list and switch archive digests and every corresponding 972-byte table in .rodata.

* Assemble 24-byte panic locations for rmp-serde/src/decode.rs lines 569, 574, 588, 593 and 621 using the original source coordinates and the vendored path. Identify the short-read error descriptor separately by its exact string, 27-byte length and tag 37. Require a dynamic relocation to each string.
* Zero all 867 measured bodies when searching for outside address references. Use the nearest other LEA to a complete matching descriptor. Decode from that other FDE's start with Capstone to verify the instruction boundary, size and calculated address. All 8,091 references agree, using 3,222 distinct outside instructions.
* Verify core functions by complete unmasked instruction regions and ELF frame extents, requiring a unique dynamic slot. Two same-layout panic functions are distinguished by the subtraction-overflow string in their own bodies. Reuse the earlier named allocator and unwind imports and resolve bcmp from its GLOB_DAT record. Nine PLT32 calls target their own source text section.
* Each placed four-byte field, including the prior switches, must differ after displacing the destination by eight bytes. Every other nonmatching byte must fall strictly inside one of the listed unplaced fields. The after totals compare the entire archive with no masks. The 45,538 unequal bytes remain part of that comparison.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14 with pyelftools 0.33 and Capstone 5.0.7. The original crate locks and licenses are retained in the cited harnesses. Build the [switch-table inputs](../RE-002-node115-rmp-tables-link/README.md) or follow this narrower command sequence from the repository root.

```sh
set -e
r=research/work-items/RE-002-node115
packet=$r-rmp-inner-shared-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/rmp-inner.XXXXXXXX")
target=x86_64-unknown-linux-gnu
for stem in any-inner std-visitors json-monomorph
do
    input=$r-rmp-serde-$stem-census
    RUSTFLAGS='-C save-temps' cargo +1.95.0 build -j2 --offline --locked --release \
      --manifest-path "$input/harness/Cargo.toml" --target "$target" --target-dir "$tmp/target"
done
python3 -B "$packet/rebuild.py" "$tmp/target/$target/release/deps"
```

Two independently compiled target directories gave the same digests.

```text
2b5d1abaa2932b9545396f58a1648be38a95f173d7478ef5b5c0d0b350ca0290  partial-code.bin
a596c6498703bb186fa35445e7026a7c5259abd11717105a2e146de696280c0a  partial-comparison.json
```
