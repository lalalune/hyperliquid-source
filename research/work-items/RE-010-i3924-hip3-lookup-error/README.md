# RE-010 #3924 · Which error implementation do the three HIP3 selectors use?

Component action-dispatch, following the calls into dex-registry and shared
error handling. Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 176dfdc5d162e2c15c84becfad9f9660fd36fe20. All addresses below are ELF
VAs in artifacts/node/115/hl-node. Static offline evidence. No gate change.

## Evidence

Each selector calls through slot 0x64e6a68 twice. Its RELATIVE addend is
0x446af70. Each also contains three copies of the same 41-byte sequence
as the rebuilt lookup at +186. Positioning the compiler's four PC-relative
fields at each occurrence reproduces all nine sequences. Each writes tag
0x156, references the 43-byte unwrap message at 0x7d3212, the vtable at
0x648c5f8 and the Location at 0x648b990, then calls through 0x64df6a0.
The other lookup's Location at 0x648b9a8 fails all nine bindings.

| Selector FDE | Lookup calls | Panic sequences | LSDA cleanup calls in sequence order |
|---|---|---|---|
| 0x2947ff0 + 1801 | 0x2948208, 0x29482a5 | 0x2948624, 0x294864f, 0x294867a | 0x29486d1, 0x29486be, 0x29486ab |
| 0x52564e0 + 1775 | 0x52566f8, 0x5256795 | 0x5256afc, 0x5256b27, 0x5256b52 | 0x5256ba9, 0x5256b96, 0x5256b83 |
| 0x5256bd0 + 1775 | 0x5256de8, 0x5256e85 | 0x52571ec, 0x5257217, 0x5257242 | 0x5257299, 0x5257286, 0x5257273 |

For each sequence the LSDA covers 35 bytes beginning six bytes after the
tag store starts. Its landing pad saves RAX and passes RSP to 0x44e0810.
The cleanup call itself has a handler through 0x64df4c0. Each selector
also has one earlier direct call to 0x44e0810 outside those landing pads.

The vtable's RELATIVE records at +0 and +24 resolve to that same drop
and 0x46ef6d0. The latter passes template c0 00 and callback 0x46dd810
to fmt::write via 0x64df6f0. The callback loads the inner reference and
jumps through 0x64e28a0 to 0x46ef710. The target switch there uses the
u16 tag and table 0x7d8c1c. Cell 342 selects 0x46f0d64, which hands the
16 bytes `Invalid perp DEX` at 0x4558a0 to writer slot +24. The
identification of the vtable method as Debug and the callback as
Display for a reference follows the Rust unwrap call and the matched
compiler symbols. The code of the forwarding method alone is ambiguous.

## Implementation and comparison

[registry.rs](registry.rs) adapts the House projection in
[houses.rs](../RE-010-i3924-label-collision/houses.rs). This build uses
Result with borrowed House values, a single shared Error and the real
drop glue throughout. Empty names select the first entry or panic on an
empty registry. Other names select the first equal string except rows
with i64::MIN at +0x378. The stride is 0x510 and the schema pointer is
at +0x4a0. Mutability of the second lookup is a hypothesis. Its body
does not write through the returned pointer.

The [MIT drop model](../RE-005-node115-error-drop-glue/candidate/src/)
supplies 418 variants and an allocator module. In the temporary copy
only, the first inert payload changes from eleven u64s to six u128s.
This forces the observed size and alignment without specifying the real
payload of tag zero. The [cap caller experiment](../RE-010-dex-cap-tree/)
also used this widening and compared five of these helpers. Here both
standalone lookups, both panic Locations, the shared vtable and the
helper definitions come from one object and one rust-lld link. No window
is added. The nested drop is already registered as node115-upper-twin-44e41b0.

| VA | Extent | Equal ET_REL | Equal outside fields | Equal LLD | Equal after placement |
|---|---:|---:|---:|---:|---:|
| 0x446af70 | 254 | 220 | 218/218 | 250 | 254 |
| 0x446b070 | 254 | 220 | 218/218 | 250 | 254 |
| 0x44e0810 | 842 | 788 | 778/778 | 842 | 842 |
| 0x44e1180 | 206 | 186 | 186/186 | 206 | 206 |
| 0x44e41b0 | 226 | 210 | 210/210 | 226 | 226 |
| 0x46ef6d0 | 58 | 46 | 46/46 | 54 | 58 |
| 0x46dd810 | 9 | 5 | 5/5 | 7 | 9 |
| Total | 1849 | 1675 | 1661/1661 | 1835 | 1849 |

[records.json](records.json) retains input hashes, object, linked and
placed text, all 47 four-byte RELAs (offset, type, addend, symbol,
linked and assigned destination), dynamic bindings, table bytes and
frame records. Each Rust FUNC and linked section has the full FDE
length. Only PC32, PLT32 and GOTPCREL fields are excluded in the fixed
column. The seven residual operands use these explicit assignments.

| Reference | Link | #115 |
|---|---|---|
| bcmp in both lookups | 0x64df4b0 | 0x64df9f8 |
| unwrap_failed in both | 0x64df4b8 | 0x64df6a0 |
| Debug template | 0x434c3e | 0x43b857 |
| fmt::write | 0x64df4a8 | 0x64df6f0 |
| Display import | 0x64df498 | 0x64e28a0 |

[group.ld](group.ld) constrains section and GOT addresses. LLD places
225 signed drop-table entries across four tables, both vtable methods,
two Location records and their path pointer relocations exactly. The
path remap and line/column pairs 11/29 and 17/33 are supplied constraints.
The three destructor bodies agree with no post-link adjustment. The
allocator GOT address and resume PLT entry agree. The local allocator
slot still uses GLOB_DAT where #115 uses RELATIVE. LLD discards .eh_frame
in this limited link. The verifier separately places compiler CIE and
FDE records and checks every byte, including padding, and all five LSDAs
(148 bytes). The single-lookup trial had four excess trailing FDE bytes.
Compiling both lookups together removes that difference.

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.33, Capstone 5.0.7,
GNU ar, rustc 1.95.0 and its bundled rust-lld. [verify.py](verify.py)
uses the existing [locked vendored graph](../RE-010-node115-error-drop-copies/Cargo.toml)
in two independent work directories. Edition 2021, opt-level 3, overflow
checks, ThinLTO, 16 codegen units, four build jobs, locked and offline.
Only the authored tests run. The static library and comparison link are
never executed.

```sh
set -o pipefail
p=research/work-items/RE-010-i3924-hip3-lookup-error
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/registry.rs"
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
python3 -B -m unittest tests.test_unwind_comparison_115
make verify catalogue-check
```

## Results and limitations

[Offline output](offline.log) includes the original layout control. Its
96-byte, align-8 error yields the identical 842-byte drop object but
two 262-byte lookups and the wrong vtable layout. Controls also shift
starts by one, flip one bit at each byte, shift each destination by
eight, swap Locations and change the tag. Four tests exercise default
and missing names, duplicates, sentinel neighbors, UTF-8, embedded NUL,
mutation and both panic paths with a test-only renderer.

The production comparison imports the Display implementation. The
14,879-byte formatter, actual writer, allocator, nested trait-object
calls, panic runtime and dynamic loader remain external. The nine
inline sequences are partial observations in three unbuilt selectors
and add no separate bytes. Next reconstruct the surrounding success and
error joins, including how 0x52564e0 chooses between 0x44e0810 and
0x51c0fd0, before claiming a selector match.
