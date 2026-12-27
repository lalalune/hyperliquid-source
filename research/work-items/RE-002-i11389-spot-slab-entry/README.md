# RE-002 #11389 · Spot slab JSON Entry reader at 0x4219a10

Foundation, dependency `vendored-crates`. Reference and source base
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends.

## Result

The [P07 vector study](../RE-001-node115-foundation-p07-entry-vec-visitors/)
recovered the caller but produced a 981-byte reader. What reproduces
the 893-byte function it calls? The derived `Entry<BookOrder>`
deserializer in [entry.rs](entry.rs) uses a 272-byte layout with
two owning vectors, a leading discriminant and a separately retained
serde_json error destructor. Its complete unlinked STT_FUNC matches
the node FDE at `0x4219a10..0x4219d8d` outside the compiler's
relocation fields.

| Comparison | Result |
| --- | --- |
| Raw equal | 788 / 893 |
| Equal outside ELF RELA fields | 785 / 785 |
| Four-byte fields, each with addend -4 | 11 PLT32, 8 PC32, 8 GOTPCREL |
| Unwind and exception-table comparison | equal in both clean builds |

Only this FDE receives credit. [bodies.bin](bodies.bin) contains
its unmodified object bytes. [records.json](records.json) gives both
hashes, every operand offset and target, and the observed name table.

## Evidence

The 527-byte Vec visitor at `0x38a1f30` calls this reader at
`0x38a1fd3`. The [book JSON study](../RE-006-json-orders-1ebf600/)
identifies the Spot path by the occupied-value reader at `0x409a820`.
The probe checks the call site and the destination of the inner call at
`0x4219b6e`. A quoted variant uses the unit access helper at
`0x3fba4a0`, while an opening brace leads to the variant helper
at `0x3f7e8c0`. The two output copies request 0x110 bytes each.

The occupied arm passes `BookOrder` at `0x7d28fa` and a table of
twenty string slices at `0x648be80`. Both the node's relative
relocations and the object's references across codegen units resolve
to the following pairs, in order.

| Short | Long | Short | Long |
| --- | --- | --- | --- |
| p | prev_key | n | next_key |
| i | is_position_tpsl | r | resting_sz |
| O | orig_sz | P | priority_rate |
| u | user | t | tif |
| c | core | o | oid |

The verifier checks the `newtype variant` string and the Expected
vtable with its formatting slot at `0x5c4f180`. It follows memcpy
through GLOB_DAT and _Unwind_Resume through the PLT and JUMP_SLOT.
The overflow paths reference serde_json de.rs at line 1882, column 17
in both images. The read.rs location is line 570 in the node and line
597 in the probe, column 9 in both. File paths also differ. These are
data comparisons outside the unlinked function. No linked match is claimed.

## Limits

The [P02 layout study](../RE-002-node115-rust-core-p02-state-drops/harness/src/common.rs)
supplies the `E1<8, 2>` prefix model. The probe extends it to the
observed copy width. The names are observed. The Rust field types
are layout substitutes and the original enum and market names are
inferences. The inner BookOrder parser, other market, drop helpers
and application behavior are outside this claim.

## Reproduction

Run from the repository root with Python 3 and rustc 1.95.0 with
x86_64-unknown-linux-gnu installed. Two fresh temporary Cargo homes
use local dependencies, locked and offline. The dependency profile
has LTO off. The probe uses checked overflow, optimization level 3,
16 codegen units, ThinLTO, import limit 100 and v0 symbols. The
cdylib build emits objects only. No target or probe is executed.

```sh
p=research/work-items/RE-002-i11389-spot-slab-entry
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_spot_slab_entry_115.py
```

The first capture used `--write`. [offline.log](offline.log)
records both builds, three source controls, eight bit changes and a
changed displacement for each field. Removing the error-drop reference
leaves the same extent and differs at +873. Exporting the single
reader moves the body to the enum deserializer. The third control
removes one u128 from the layout. All controls are rejected.
No gate change is requested.
