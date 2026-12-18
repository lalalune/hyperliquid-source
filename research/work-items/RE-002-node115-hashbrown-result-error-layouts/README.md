# RE-002. Result error layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Eleven existing Rust core same-extent candidates cover 1,265 bytes.
The full unmodified compiler sections improve direct equality from
983 to 1,070 bytes. Outside 55 four-byte compiler references the
comparison improves from 958 to all 1,045 bytes. The remaining 195
different bytes are inside those fields. No whole body matches literally.

## Scope

Ten distinct compiler sections occupy 1,178 bytes in `bodies.bin`.
`records.json` stores each full comparison including the previous raw
candidate. `trials.tsv` retains competing methods and profiles, including
equivalent aliases. In each root the verifier builds 22 profiles,
checks native FDE extents, requires the compiler symbol to occupy its
whole section, compares the unmodified bytes and checks the role and
destination of every relocation. The probes use inferred layouts.
A passing section cannot identify the original application type,
the complete build configuration or the upstream crate version.

* `mixed-4-vec` supplies the MessagePack results at 0x14a9480 and
  0x187da50. Both seven-arm tables are checked, including the I/O
  cleanup paths at 0x14a88b0 and 0x189e140. The I/O bodies qualify
  separately at 206 bytes while the local 170-byte variant differs.
* `mixed-4-rmp` supplies the 140-byte and 125-byte results at
  0x22fb120 and 0x2c93c10. Their success alternatives use Bytes and
  padded Content layouts. The 445-byte Content section referenced
  at 0x2c9d3f0 has the compiler digest preserved by
  [the newtypes census](../RE-002-node115-deps-wave-newtypes/).
  The alternate 209-byte I/O cleanup qualifies at 0x2308f50 and
  0x2c96c90. The local 173-byte candidate misses.
* `tags-1-plain` supplies seven results at 0x1d94fc0, 0x1d9b1a0,
  0x1d9dfa0, 0x1da2940, 0x1da4a00, 0x1da4e30 and 0x1da7fa0.
  The shared serde_json ErrorCode cleanup at 0x1daeb80 qualifies
  separately at 242 bytes under `tags-4-plain`. The 206-byte local
  candidate and seven payload length misses remain negative evidence.
  [The JSON result niche checks](../RE-002-node115-json-result-niches/)
  independently follow error branches into that same helper.

At 0x1d9dfa0 the earlier PC32 field at +12 covers the native ModRM
byte. Loading the discriminant after a sixteen-byte prefix requires
one extra displacement byte. The independently compiled five-case
wide discriminant places the PC32 field at +13, matching the native
instruction and the sixteen-byte value 5 at 0x4507f0. The verifier
checks the previous field and both instruction encodings. The field
counts, widths, kinds and addends are retained.

Negative controls mutate each of the 1,265 compiler bytes, redirect
every field and alter each of the 56 table bytes. Helpers and
application payloads receive no new owner or credit. This bounded
comparison leaves the full reconstruction and equality gates open.

## Offline replay

Run on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33. Use a fresh
build directory for each repeat. The [offline log](offline.log) records
the two compiler roots. The captured node and the probes stay unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-result-error-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/result-error-layouts.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
