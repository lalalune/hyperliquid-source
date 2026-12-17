# RE-002 · Error::type_id for LengthDelimitedCodecError

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [codec build](../RE-002-node115-tokio-codec-link/README.md) left
one method at 0x5cfeed0 open. Its 16-byte compiler TypeId is absent in
the target's read-only data. The [new comparison](linked-comparison.json)
recovers the address from another crate. All 14 method bytes agree with
the FDE without masking. This establishes the instruction bytes only.
Recreating the historical constant and crate graph remains open.

## Independent address evidence

1. The [vendor census](../RE-002-node115-vendor-census/README.md) places
   h2's `codec::framed_read::map_err` at 0x17895f0. Its 237-byte
   source body matches at 209 positions before linking. All 28 differences
   are inside eight compiler relocations. The h2 archives for 0.3.26,
   0.3.27 and 0.4.11 have identical source for this function and the same
   single downcast to LengthDelimitedCodecError. This leaves the precise
   h2 version ambiguous.
2. At 0x1789660 the source body calls the error method through slot
   +56. It loads the returned vector, compares its bytes against the
   RIP-relative constant at 0x1789668 and tests all 16 equality bits.
   The sole PC32 field in this sequence starts at caller offset 124.
   The signed displacement from 0x1789670 selects 0x452350.
3. Codec object section sizes and alignments locate the method
   independently. The compiler's paired vtables and source locations
   identify a unique 264-byte block. All nine relative pointers agree,
   including slot 0x64c7078 of the error vtable at 0x64c7040.
   Section 7 of tokio_util-06 has a single PC32 relocation at +6 to
   section 12. Linking it against 0x452350 with addend −4 reproduces
   the entire method. The method's own displacement is never an input
   to placement. Shifting by +1, −16 or +16 breaks the comparison.
4. Linker alignment of the four methods from 0x5cfeea0 plus the
   [codec](../RE-002-node115-tokio-codec-link/linked-text.bin),
   [logging](../RE-002-node115-tracing-log-link/linked-text.bin) and
   [dispatch](../RE-002-node115-tracing-dispatch-link/linked-text.bin)
   runs gives [6,144 continuous bytes](linked-text.bin) ending at
   0x5d006a0 exclusive. This adds one body to the registry. The h2
   caller, earlier methods, alignment, following downcast and data
   receive no additional credit.

## Offline replay

Use the locked codec probe with Rust 1.95.0, binutils, Python with
pyelftools 0.33 and the cached crates. No captured code or probe ran.
The [offline results](offline.log) include the replay from a fresh
build directory and the independent earlier build.

```sh
p=research/work-items/RE-002-node115-tokio-typeid-link
base=research/work-items/RE-002-node115-tokio-codec-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=2
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show c9023db81f3f540d9cb3966eb5583151779be133:research/byte-windows.json > "$d/base.json"
bash "$base/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --cache "$cache"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
