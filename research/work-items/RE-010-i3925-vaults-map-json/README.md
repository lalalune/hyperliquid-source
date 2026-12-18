# RE-010 #3925 | VaultRelationship JSON map visitors

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 9ec901fb6b. Can the two 2816-byte JSON map visitors
already compared by RE-001-node115-state-json-readers be placed with
both target bodies erased? The earlier candidates remain in fp-vaults.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2, GCC 13.3.0 driver,
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Run at repository root
with fresh output directories. No node, visor or harness execution.
The original state JSON reader harness and lock are unchanged. To limit
disk usage, link.sh copies just the post-ThinLTO objects passed to cc
and forwards the link arguments unchanged.

```sh
set -e
p=$PWD/research/work-items/RE-010-i3925-vaults-map-json
d=research/work-items/RE-001-node115-state-json-readers
for packet in "$p" "$d"; do (cd "$packet" && sha256sum -c MANIFEST.sha256); done
out=$PWD/work/replay-vault-map-json
export CARGO_INCREMENTAL=0 RUSTFLAGS="-C symbol-mangling-version=v0"
for i in 1 2; do
    export SAVE=$out/map$i/release/deps
    mkdir -p "$SAVE"
    cargo +1.95.0 rustc -p alt_state_decode_bin --bin alt_state_decode_bin \
        --manifest-path "$d/harness/Cargo.toml" --release --offline --locked -j 3 \
        --target-dir "$out/tmp$i" -- -Clinker-flavor=gcc -Clinker="$p/link.sh"
    ln "$out/tmp$i/release/alt_state_decode_bin" "$SAVE/../alt_state_decode_bin"
done
python3 "$p/check.py" "$out/map1" "$out/map2" >"$out/replay"
cmp "$out/replay" "$p/offline.log"
python3 -m pytest -q tests/test_alt_state_decoders_115.py::StateJsonReaders
```

Use --write for the binaries and records, --register to update the two
existing rows via tools/vaults_registry_i3925.py, then make catalogue.

## Observations

Both builds give the same ELF digest and the original object section.
The derived Rust VaultRelationship visitor consumes a map with type
and data keys. The full STT_FUNC and FDE lengths agree. Masking only
the 71 four-byte relocation fields gives exactly two FDE hits in #115.

| Direct E8 | Visitor range in ELF VAs | Object equal | Placed equal | Table |
|---|---|---:|---:|---|
| 0x1ed3fdc | [0x2863220, 0x2863d20) | 2543 | 2816 | 0x5f7e5c |
| 0x40738bc | [0x4443c50, 0x4444750) | 2549 | 2816 | 0x7cc7f0 |

With the two regions zeroed in memory, callers 0x1ed3f10 and 0x40737f0
reach 226-byte sequence visitors which call the 3391-byte JSON seeds.
Those seeds supply the enum name and common helper references. Each
535-byte tag reader shares a 378-byte helper with its sequence visitor.
A 104-byte map helper selects the 202-byte tag/content field visitor.
The 199-byte buffered seed is identified by the same enum name.
Each content reader calls 538- and 1079-byte visitors that both call
back into it and shares the 102- and 256-byte callees of the parent.
This is a structural inference from observed sizes and edges.

MessagePack siblings 0x2862730 and 0x4444750 supply type/data, duplicate
and missing-field diagnostics, the normal/child/parent array and content
drop. This uses their observed #115 edges. The earlier MessagePack
packet also consults JSON sibling edges. These separate erasure checks
do not demonstrate simultaneous linking of the two families.

Four object PC32 entries in the table section reference the compiled
visitor. Subtracting each field offset from its addend gives the labels
+2623, +2616, +1951 and +1969. A scan of aligned .rodata finds exactly
one table per start. All 25 symbol assignments are used to fill the
object fields as destination minus four minus field VA. Each placed
body occurs once. Flipping an opcode, shifting, truncating, crossing
the bindings, moving any destination by one or perturbing any label
fails. CIE and FDE compare after placing the CIE distance, personality
slot, function start and LSDA pointer. The LSDA spans compare for
152 bytes plus four following zeros. All 24 sites end within the body.

## Results and limits

object.bin, placed.bin, records.json and offline.log retain the compiled
section, both placements, symbols, offsets, helper hits, frames, raw
table bytes, decoded label offsets and controls. The two existing
windows gain 540 equal bytes. No additional physical extent or gate.

Of 16 compiled helpers, 14 lower and 13 upper match outside relocations.
The 207-byte error helper reaches 102-byte bodies and the 3224-byte seed
corresponds to 3391-byte bodies. The upper content reader is 1767 bytes
against 1676. The panic location is selected from caller and seed
references to line 570 column 9. The harness uses a different location.
Helper placements, source revision of the JSON fork, vtables and full
ownership remain unresolved. Next compare the two 3391-byte seeds with
the RE-001-i3925-vaults-relationship-json build.
