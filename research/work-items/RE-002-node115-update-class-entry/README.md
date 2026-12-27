# RE-002 #11389 · Compact JSON update_class entry

Foundation, dependency `vendored-crates`. Source base
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Static comparison against
Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends.

The complete `0x50983d0..0x50985f0` FDE matches a 544-byte object
function for `SerializeMap::serialize_entry::<str, UpdateClass>` using
a compact serde_json serializer on a borrowed byte vector. The unlinked
object agrees on 502 raw bytes, including all 492 bytes outside 13 ELF
RELA fields. The unwind comparison passes. Only this entry is registered.

## Evidence

[The compact events investigation](../RE-001-node115-pretty-funding-pairs/README.md)
identified an update class member and measured its enclosing sequence
entry. This probe isolates the class writer. In the 365-byte event
serializer at `0x51cccc0`, the call at `0x51ccd0f` passes a pointer to
offset `+0xc0` in the event and a 12-byte key, `update_class` at
`0x91fc2f`. The writer reads the tag at `0x5098457`. After the colon
and opening quote, the comparison at `0x5098498` selects eight bytes
of `Fallback` on tag 1 or six bytes of `Normal` otherwise. These
observations motivate two unit variants. The original Rust names and the
type's complete valid value set remain unknown.

[records.json](records.json) lists the exact fields. All are four bytes
wide with addend -4. The verifier recomputes each destination from
the node displacement and checks the Rust object's field kind and symbol.

| Object offsets | ELF kind | Node destination |
| --- | --- | --- |
| 103, 236 | PLT32 | Key and value escaping at 0x50a3510 |
| 209, 223 | PC32 | Fallback at 0x459b10, Normal at 0x91c232 |
| 288, 295 | PC32 | Panic text at 0x91c251 and Location at 0x64a1ea0 |
| 306 | GOTPCREL | Slot 0x64df730 points to panic at 0x1680e60 |
| 339, 378, 411, 444, 477, 522 | PLT32 | Vector reserve at 0x5963a10 |

Both object and node locations describe serde_json src/ser.rs line 641,
column 42. Their build paths differ. The escape helper also matches
all 512 fixed bytes of 552 and its unwind data. Reserve is 127 bytes
locally and 142 on node. Investigating allocator inlining there is a
separate step. The caller and helpers receive no credit. This comparison
leaves final addresses, transitive dependencies, executable identity and
runtime behavior open.

## Reproduction

Use Python with the repository's comparison dependencies, Rust 1.95.0,
the x86_64-unknown-linux-gnu standard library and /usr/bin/true. Run
from repository root.

```sh
p=research/work-items/RE-002-node115-update-class-entry
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_update_class_entry_115.py
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The rebuild uses fresh Cargo homes, the lockfile and repository sources
offline. It pins serde_core 1.0.229 and serde_json 1.0.154 with raw_value
and unbounded_depth, opt-level 3, checked overflow and two codegen units.
The verifier checks the vendored ser.rs digest and gives
`format_escaped_str_contents` an `inline(never)` hint in a temporary
copy, following the compact events probe. The modeled unit-variant
serializer uses `inline(always)`. The other map and reserve instantiations
in [main.rs](main.rs) influence optimizer decisions. These are modeling
choices. The linker is a no-op and no node or probe binary runs.

[offline.log](offline.log) records two matching builds and two independent
negative builds. Replacing Normal with Regular changes the encoded length.
Replacing Fallback with Failover leaves the machine code unchanged and
fails the literal check. The replay also rejects one bit change at each
fixed byte and a changed destination for every relocation.
