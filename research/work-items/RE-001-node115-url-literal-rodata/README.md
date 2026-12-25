# RE-001 #3929 · URL literal sections reached from placed functions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, dependency vendored-crates. Reference 4cf21d7832.
Which unmerged inputs of the [URL link](../RE-002-node115-url-source-link/)
are addressed directly from its 27 placed bodies?

## Reproduce

Run from the root on Linux x86-64 with Rust 1.95.0, Python 3.12,
pyelftools and Capstone 5.0.7. The locked offline URL 2.5.4 probe
retains ThinLTO objects and remaps source paths. Static analysis only.

```sh
u=research/work-items/RE-002-node115-url-source-link
p=research/work-items/RE-001-node115-url-literal-rodata
for out in work/url-a work/url-b; do
    export CARGO_TARGET_DIR="$PWD/$out/url" CARGO_BUILD_JOBS=5
    bash "$u/compile.sh"
    python3 -B "$u/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
    python3 -B "$p/url_inputs.py" "$CARGO_TARGET_DIR" >"$out/inputs.log"
    cmp "$out/inputs.log" "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Add `--register` to the inputs command to recreate the shard.
The existing [literal registrar](../RE-001-node115-decoder-literal-rodata/literals.py)
hardcoded the decoder ID and output name. Calling it for these foundation
inputs would overwrite the existing decoder shard. The optional family
argument selects a separate URL shard. Its default preserves the decoder
IDs and paths.

## Evidence and comparison

ELF VAs equal file offsets here. Exclusive ends. [records.json](records.json)
lists every PC32 reference with its instruction bytes, VA, field offset,
consumer and input hash. Each section's leading consumer is the first
by address. Count all references for the full set of 15 consumers.

| Range | Bytes | Direct references | Contents |
| --- | ---: | ---: | --- |
| 0x93fda3..0x9400a3 | 768 | 8 | Uppercase percent escapes for every byte |
| 0x9400a3..0x9400ac | 9 | 6 | Bounds assertion |
| 0x95039c..0x950423 | 135 | 6 | Three string boundary assertions |
| 0x950428..0x9504f1 | 201 | 12 | Scheme names, separators and panic text |
| 0x950800..0x95081e | 30 | 25 | IPv6 separators, brackets and number diagnostic |

Resolve intra-object and external symbols from the compiled objects.
Check complete registered FDEs, unlinked hashes and the prior URL link's
fields, then reapply them and compare all code bytes. For each selected
PC32 input require a zero section offset and addend −4. Independently
decode the RIP-relative LEA and recover its destination. All uses of an
input must agree on one address. Compare complete allocated, unmerged,
relocation-free PROGBITS sections from the objects. No target bytes
supply [compiled.bin](compiled.bin). No masks.

## Results and limits

Two builds reproduce 17 sections, 1,143 bytes, 57 references. The percent
table also matches independent formatting of 0 through 255. Colon bytes
at 0x950432 and 0x950800 have distinct placements with two and 22 uses.
Both one-byte shifts fail for every section. Flipping the low bit at
each distinct first, middle and last position reports exactly that offset.
[Offline log](offline.log) includes one reference per section.

The remaining input, url-1 section 85, contains the five bytes of
`Error` between 0x950423 and 0x950428 in the earlier concatenation.
No direct reference from these 27 bodies. It stays out. Next check
the separate 25-byte core Debug formatter for a registered consumer.
Merged constants, indirect locations, helper identity, unwind and
full ELF identity remain open. No new function credit or gate change.
