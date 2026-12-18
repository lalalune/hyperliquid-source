# RE-007 #3916 · ReferenceOracleConfigs JSON and result cleanup

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Risk allocation, reference 3069337ca3. Does the two-field JSON reader
called by ReferenceOracle require both fields, and what representation
does its error cleanup consume?

## Evidence

The [inventory](../RE-007-node115-risk-function-inventory/inventory.tsv)
lists 0x1f39a30 as called only by risk. The parent ReferenceOracle
at ELF VA [0x1f053d0, 0x1f073ac) calls it at 0x1f05857 and 0x1f065f1.
The [owner table](../RE-001-node115-function-owners/type-owners.tsv)
lists mixed evidence for ReferenceOracleConfigs. We use the parent
allocation for two dependency windows. Neither earns first-party credit.

* The reader spans [0x1f39a30, 0x1f3a88b), file [0x1f38a30, 0x1f3988b).
  At 0x1f39bba it tests the single byte 0x64. The three-byte case
  at 0x1f39c20 XORs the first word with 0x746b and the last byte
  with 0x6f. These are `d` and `kto`. Other keys reach ignore_value
  at 0x1f39cab. Duplicate errors load the corresponding keys at
  0x1f3a68a and 0x1f3a623, then the template at 0x43351a.
* Missing `d` reaches 0x1f3a099 and the missing-field template at
  0x4325c4. In array mode the missing first element reaches 0x1f3a3db.
  Descriptor 0x6422508 selects the 45 bytes at 0x5d5376,
  `struct ReferenceOracleConfigs with 2 elements`. The other Expected
  vtable at 0x6426310 selects 0x2773110 and the short type text at
  0x7c8753. The configuration calls at 0x1f39d4e and 0x1f39eb3
  both select 0x1e79950.
* Missing `kto` takes the empty case at 0x1f3a207 in map mode and
  0x1f3a2a0 in array mode. Both select capacity zero and pointer 8.
  Present entries call the [small-map reader](../RE-002-node115-elf-json-small-map/)
  at 0x2d64280 from 0x1f39dd8 and 0x1f3a0f8. The map result occupies
  32 bytes at stack +0xd0 before the 24-byte configuration at +0xf0.
* The four calls from 0x1f3a7fd through 0x1f3a833 select the second
  FDE [0x1d9fd90, 0x1d9fe76), file [0x1d9ed90, 0x1d9ee76).
  Negating the first qword separates the high-bit-only tree case
  from the error tag 0x8000000000000001 and the deque capacity.
  The tree loop calls 0x24500a0, also called at 0x1f3a166, 0x1f3a466
  and 0x1f3a4d6. The deque free multiplies by 56 at 0x1d9fe0e.
  Error cleanup drops ErrorCode at 0x1d9fdb8 and frees 40 bytes.

## Implementation and comparison

[lib.rs](lib.rs) follows the [RE-001 schema](../RE-001-node115-state-json-readers/harness/l/src/oracle_hip3.rs)
and its trackers and votes modules. It uses the RE-002 SmallMap.
[root.rs](root.rs) takes the addresses of the StrRead reader and
the tree iterator's next method in the locked
[JSON workspace](../RE-002-node115-elf-json-struct-readers/).
This second use keeps dying_next out of line in the cleanup loops.
Without it rustc emits a 3,512-byte reader
and a 131-byte drop function, with BTreeMap drop out of line.
The extra use models compilation context. The target's original
crate graph is unknown.

Two clean builds match each other. [records.json](records.json)
retains each actual ELF relocation and target destination, the raw
counts and differing offsets, decoded frame rules and LSDA bytes.
[reader.bin](reader.bin) and [drop.bin](drop.bin) are complete
compiler outputs. The sole mask is four bytes per listed RELA
with addend -4. No target bytes were used in compilation.

| VA | Raw equal | Outside relocations | PLT32 / PC32 / GOTPCREL | CFI rows | LSDA |
| --- | ---: | ---: | ---: | ---: | --- |
| 0x1f39a30 | 3428/3675 | 3415/3415 | 35 / 18 / 12 | 16 | 180 bytes at 0x1dd8b0 |
| 0x1d9fd90 | 213/230 | 210/210 | 3 / 0 / 2 | 12 | 16 bytes at 0x1c9150 |

The verifier binds all four cleanup edges to the exact drop symbol,
checks four shared destinations against both objects, resolves five
GOT slots and the unwind import, compares vtables and literals and
pins 23 target helpers by FDE and hash. Location paths differ and
read.rs has line 597 in source versus 570 in the target. The de.rs
lines agree. It rejects 70 destination mutations plus 20 controls
covering unmasked code, truncation, removed operands, addends and symbols.

## Reproduce

Run at repository root with Python 3.12, pyelftools 0.33, Capstone
5.0.7, GNU readelf 2.42 and Rust 1.95.0. Temporary builds use 16 CGUs,
ThinLTO, opt-level 3, checked overflow, v0 mangling and a no-op linker.
[offline.log](offline.log) records versions, command, hashes, the
negative build and raw results. Initial export adds `--write`.
No node or compiled probe executes.

```sh
p=research/work-items/RE-007-risk-oracle-configs-json
python3 -B "$p/verify.py" --control
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
make verify catalogue-check
objdump -dw -Mintel --start-address=0x1f39a30 --stop-address=0x1f3a88b artifacts/node/115/hl-node
objdump -dw -Mintel --start-address=0x1d9fd90 --stop-address=0x1d9fe76 artifacts/node/115/hl-node
```

Two relocation-qualified windows, zero raw and zero unmatched.
No gate change. The outer comparison does not prove the inner rate
default, enum ordering, all helper bodies, raw frame encoding,
personality binding or whole-ELF placement. Next check the 56-byte
pair decoder reached through 0x2d64280 against the key and change types.
