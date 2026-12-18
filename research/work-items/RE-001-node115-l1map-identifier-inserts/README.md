# RE-001 #3906 · Does the same L1Map insertion explain two 32-byte key sets?

Foundation, static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference baseline `dd2f2e06a8`. Two relocation-qualified whole
functions. No gate or component denominator change.

## Reproduce

From the repository root on Linux x86-64, with rustc 1.95.0 (LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, run

```sh
p=research/work-items/RE-001-node115-l1map-identifier-inserts
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py"
python3 -B "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The initial capture used `python3 -Bu "$p/census.py" --write > "$p/offline.log" 2>&1`
and `python3 -B "$p/register.py" --write` followed by `make catalogue`.
The log includes exact rustc commands and source hashes. Temporary directory
names vary. No Cargo graph or lockfile is involved. Only Rust model tests run.
The allocator driver is compile-only. No captured executable was run.

## Evidence

ELF VAs, exclusive ends. In these .text ranges file offset is VA minus
0x1000. The replay uses segment mappings and decodes callers from their FDE
starts. The six observed E8 call instructions and all operand bytes are in
offline.log. The FDE, CIE, LSDA, hashes and masks are in census.json.

| Function | FDE | LSDA | Direct calls from | Raw | Outside 11 fields |
| --- | --- | --- | --- | ---: | ---: |
| 0x3cdf6b0..0x3cdfa94 | 0x124ed3c | 0x300124 | 0x368c0fe, 0x368c187, 0x368ce2a, 0x368ced5, 0x368ddba | 955/996 | 952/952 |
| 0x4dd0ad0..0x4dd0eb4 | 0x12f991c | 0x378e1c | 0x5378af2 | 958/996 | 952/952 |

Both bodies take the map in RDI and the key address in RSI. At +0x24
the tree length is compared to 32. The ring search at +0x146 and the
comparison to 64 at +0x151 precede promotion on a full-ring miss. The
tree loop passes 32 bytes to memcmp (+0x209..+0x213), advancing by
0x20. The two vacant paths call tree insert_entry (+0x33f) or ring
insert_mut (+0x378). The result in AL distinguishes occupied (1) from
new (0). Both paths retain checks reaching the index panic. The two
Location records at 0x647dc88 and 0x649cc08 resolve to
`base/src/l1_map/entry.rs` at 64:17.

## Implementation and comparison

rows.rs supplies distinct ordered newtypes for two **inferred** uses.
The first follows RE-005-node115-bridge-request-mutation/finalized-vote-decision.
The second follows the long identifier branch of
RE-001-node115-slice20-equal/tag95-identifiers. That caller projection
leaves the operation behind IdentifierOps. Here the base map generic
itself is compared. Original type names and any zero-sized payload type
are unknown. Both use the MIT insertion model, allocator driver and
relocation traversal in RE-001-node115-l1map-payload-inserts. Holding
both possible occupied results before choosing one reproduces the checks.
The alternate direct construction has the same length but fails the
comparison in both builds, including a different branch at +0x230.

Each config has two clean 16-CGU ThinLTO builds. Each symbol spans one
complete ELF function section. bodies.bin keeps the unlinked objects'
function bytes, equal before linking. Each instance has its own caller,
symbol, FDE and relocation graph. For example the first calls resolve to
0x3dc54a0 and 0x5b77070. Crossing the two destination lists fails. No
other member of this family receives credit. Only four-byte PC32, PLT32
and GOTPCREL fields from object RELA entries are excluded from byte
equality. Each must end on an appropriate decoded instruction and resolve
to the recorded VA. Check literal and Location contents, GOT relocations,
the resume stub, CFI (except trailing nop padding and relocated pointers)
and both 24-byte LSDAs. Reject short and long inputs and one low-bit flip
at every byte, including displacements. Rust tests cover 31/32, 64/65,
a duplicate at capacity and byte order. They supplement the static comparison.

## Results and limitations

1,913/1,992 bytes equal raw, 1,904/1,904 outside 22 fields. Across
the two graphs 30 distinct supporting helper starts also qualify. None
is newly registered here. Three do not rebuild in this configuration.
Both dying_next instances (0x3911120, 0x51e48d0) compile to 958 versus
938 bytes. The ring collector 0x3daec70 compiles to 432 versus 623,
while 0x5b91a70 matches at 432. Separate rust-alloc comparisons exist
in RE-002-node115-wave20-mono-link and RE-002-node115-alloc-ring-row-units.
Those do not establish a common link. The next test is to retain an
additional deque iterator consumer and compare 0x3daec70 again. No
vtable dispatch was identified in the roots. External libc, allocator,
panic and unwinder implementations, integrated layout and whole-ELF
identity remain open.
