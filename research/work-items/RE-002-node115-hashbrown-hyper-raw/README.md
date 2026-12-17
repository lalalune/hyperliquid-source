# RE-002. Unrelocated Hyper probe methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [rebuild](rebuild.py) reads complete STT_FUNC sections from
the [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
hl_w17_conc probe. Rust 1.95.0 compiled the locked crates, including
bytes 1.11.1 and h2 0.3.26, with ThinLTO. The sections have **zero
relocations**. All 648 bytes in [bodies.bin](bodies.bin) are compiler
output. No instruction fields are edited or masked. The [records](records.json)
retain all full-FDE matches, original Wave 20 exclusions where present
and independent evidence outside the matched functions.

- Three 69-byte matches at 0x1531940, 0x1768140 and 0x2b77ea0 agree
  with h2 Prioritized's Buf::remaining. Four direct calls in separate
  FDEs confirm all three entries. The [earlier tagged count
  reconstruction](../RE-001-node115-tagged-count/) describes the
  two tag widths, saturating subtraction and limit at offset 0x28.
  This adds complete compiler-body comparisons for those observations.
- Twenty-two 21-byte methods agree with two different compiler symbols,
  the drop glue for Bytes and for h2 Protocol. Each has a RELATIVE slot
  in .data.rel.ro. Twenty-one carry a following size and alignment of
  32 and 8, compatible with the four-word receiver. These are assigned
  to rust-core drop glue only. The remaining method at 0x4534de0 has
  88 and 8, so it stays outside the proposed 24 intervals despite byte
  equality. A size match alone cannot determine an original type.

The Wave 20 rejection list recorded no qualifying tier for 14 short
methods and all three 69-byte bodies. The old rule for small repeated
bodies required at least two relocations. These sections have none.
That negative result is preserved. Here direct callers or separate
dispatch records provide additional evidence, used only after complete
byte and SHA-256 equality. Neither a unique source type nor original
package version is asserted. No first-party credit or gate changes.

## Offline proof

The [log](offline.log) records two byte-identical replays in separate
compiler roots. All 25 candidate bodies, including the excluded one,
reject edits of every individual bit and both extent changes. No node
or probe execution is required. Use Rust 1.95.0 on Linux x86-64 with
pyelftools 0.33 and Capstone 5.0.7. From the repository root repeat
the following with a fresh build directory each time.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-hyper-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
p=research/work-items/RE-001-node115-wave20-unattributed-a-census
mkdir -p work
build=$(mktemp -d "$PWD/work/w17-raw.XXXXXXXX")
h=hl_w17_conc
CARGO_TARGET_DIR="$build/$h" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$p/harness/$h/Cargo.toml" --release --locked --offline
python3 -B "$d/rebuild.py" "$build"
```
