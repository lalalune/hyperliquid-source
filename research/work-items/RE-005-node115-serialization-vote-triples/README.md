# RE-005 #3929 serialization, tuple decoding of vote signatures

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e6414f6836. Can a single compiled object set reproduce both vote
suffix readers and the address/signature row callback? Three selected
FDEs, no gate change. Static reads only.

## Evidence

[records.json](records.json) includes full instruction bytes, symbols,
unwind data, xrefs, digests and every relocation. Addresses are ELF VAs.
The unwind header and individual FDEs agree. All use CIE 0xca6ed8 (zR).
All 149 CFA program bytes and all three CIE comparisons agree. No LSDA.

| Target, end exclusive | FDE | Raw equal | Equal outside RELAs |
| --- | --- | ---: | ---: |
| 0x542efe0..0x542f1c2 | 0xf7d6ec | 476/482 | 474/474 |
| 0x542c290..0x542c4f9 | 0xf7d5c4 | 608/617 | 605/605 |
| 0x542bfd0..0x542c28e | 0xf7d584 | 693/702 | 690/690 |

The [address callbacks](../RE-005-node115-serialization-address20-reader/)
call the first two readers at 0x5820efc and 0x5820d1c. The latter starts
with a call to 0x5821250 at 0x542c2aa. The [paired maps](../RE-005-node115-serialization-paired-maps/)
pass 0x542bfd0 in RDX at both 0x5ad0b01 and 0x4de604d. Its first call
at 0x542bfe8 goes to the 20-byte reader 0x581fec0. Both prefix readers
must produce tag 18 to proceed.

Each path then calls 0x5821540 twice, followed by an inlined single-byte
read. For instance, 0x542eff8 and 0x542f03c read successive four-word
groups. A nonzero low tag from the first skips the second. Neither error
consumes the trailing byte. At 0x542f0ed only mode 1 charges the byte.
Count MAX branches to error before addition. The store at 0x542f10d
precedes the unsigned old-count >= limit branch. At one below a positive
limit the charge succeeds. Zero remaining bytes produces tag 0 with
one missing. Otherwise 0x542f127 reads a byte, advances the pointer and
decrements the remaining length. The store at 0x542f1ac writes the byte
at result+72 without restricting its value. These are static boundary
deductions. No signature validation or cryptographic behavior is implied.

The same-size FDE search also finds 0x2e3c0f0 for the 482-byte body.
The greeting loads that callback at 0x2ce21cd and 0x2ce225f. Its calls
at 0x2e3c108 and 0x2e3c14c reach 0x2cd7d90 (540 bytes), distinct from
0x5821540 (479 bytes). Only the upper body is credited, supported by
its shared destinations with both other readers. The alternate remains
open. No additional matching FDE was found for the other two bodies.

## Implementation and comparison

[readers.rs](readers.rs) decodes a triple of two four-word groups and
a byte, then converts that tuple into the signature wrapper. [tuple.rs](tuple.rs)
supplies generic tuple decoding and metered groups in the fork rlib.
The address row uses an additional address wrapper and the generic pair
reader. These are inferred Rust shapes. A direct field-by-field probe
produced 291 bytes for the signature. Adding an inline hint to the triple
in this build changes the three extents to 486, 252 and 447 bytes.

[bodies.bin](bodies.bin) concatenates three unchanged rustc sections.
1,777/1,801 bytes agree raw and 1,769/1,769 outside eight four-byte
PLT32 fields with addend -4. Each object operand is zero and each
target E8 is checked against the corresponding helper role and FDE.
No RIP-relative data, indirect calls or vtable references in the three
bodies. The same-build helper extents are unmatched at 338 vs 479 for
limbs, 224 vs 229 for u64 and 99 vs 141 for address. No helper credit,
link layout, behavioral equivalence or full component identity claim.
Next isolate the 479-byte limb reader in this same tuple build.

## Reproduce

From repository root on Linux x86-64, Python 3.12, Capstone 5.0.7,
rustc 1.95.0 (59807616e), LLVM 22.1.2. The [checker](rebuild.py) reuses
the MIT [response probe](../RE-005-node115-serialization-rpc-response/)
fork assembly and the wave 2 ELF parser. Direct rustc, edition 2021,
v0 symbols, opt-level 3, checked overflow, one CGU with embedded bitcode
for the rlib and ThinLTO with 16 CGUs for node. No Cargo dependencies,
linking or execution. [Offline log](offline.log) includes two builds,
the inline negative, first and last byte flips and nonzero call fields.

```sh
p=research/work-items/RE-005-node115-serialization-vote-triples
python3 -B "$p/rebuild.py" --write --controls
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_vote_triples_115
```

Omit `--write` for read-only comparison. Register with
`python3 -B "$p/rebuild.py" --register` and `make catalogue`.
