# RE-010 #3924 · Reference oracle admission in both nested layouts

Component action-dispatch. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 26cf86cf96. Static ELF virtual addresses, exclusive ends.

## Evidence

Both outer routers select slot 24 (ValidatorL1UpdateReferenceOracle).
The verifier reads the signed table entry, checks the arm's argument
moves and call and compares the complete wrapper FDE. The 208-byte
peer handlers from the [inventory](../RE-010-node115-action-entry-inventory/entries.tsv)
independently call the same writer at offset +23.

| Layout | Router / table | Call | FDE | Peer call | Writer |
| --- | --- | --- | --- | --- | --- |
| Timed | 0x54a3a00 / 0x92688c | 0x54a3eb9 | 0x55412f0..0x5541b0c | 0x534bca7 | 0x54ce5a0 |
| Recording | 0x54a2f90 / 0x92671c | 0x54a3449 | 0x552f980..0x553019c | 0x534bd77 | 0x54cd990 |

At +0x5b4 each wrapper copies the last dword of the 20-byte caller
then copies the first 16 bytes. The writer call at +0x5e1 receives
that stack copy and the payload pointer. At +0x5eb the comparison
against 0x1a2 selects success. The code reads three words and uses
overlapping, unaligned loads and stores before writing 12 at +0x645.
The unequal path at +0x766 copies the error and writes 15 at +0x7d8.
Both tags are written to the first output byte. These branches agree
with the central wrapper's vector result model. Neither the elements
of the vector nor the original error enum are established here.

## Implementation and comparison

[census.py](census.py) applies the MIT [validator](../RE-010-node115-validator-dispatch/handlers.patch)
and [reference](../RE-010-node115-reference-wrapper/reference.patch)
Rust patches to the account harness. Use wave 1's two-step alias lookup
and wave 2's state shift of 0xb70 in recording. The unchanged opaque
writer boundary captures the context pointer, producing 2133 bytes
instead of 2076 in each layout. The non-capturing model from
[wave 5](../RE-010-node115-timed-recording-wrappers-wave5/README.md)
keeps the mutable argument live using a field update inside the opaque
callee. That update has no inferred protocol meaning. Only the caller
is compared. Both builds use ordinary ThinLTO.

[offline.log](offline.log) reports 4054/4152 raw and 4032/4032 equal
outside relocation fields. Zero raw-identical, two relocation-qualified,
zero unmatched of two selected FDEs. [bodies.bin](bodies.bin) contains
unplaced compiler sections. [census.json](census.json) retains input
and baseline hashes, compiler flags, complete target bytes, symbols,
30 signed four-byte PC32, PLT32 and GOTPCREL fields with addend -4,
and helper FDE hashes. The verifier checks the memcmp import, panic
GOT entries, unwind PLT, indexmap Location and each direct target.
Eight independent operand mutations change the caller offset, return
discriminator and two result tags. Thirty one-byte field changes
redirect the expected destinations. All are detected.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU patch, rustc 1.95.0
(59807616e) and the locked Cargo cache. From the repository root run

```sh
p=research/work-items/RE-010-node115-reference-admission-pair
python3 -B "$p/census.py" --write
python3 -B "$p/census.py" >work/reference-repeat.log
cmp "$p/offline.log" work/reference-repeat.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The builds include an unused BTreeMap import warning. No target
execution. The [group packet](../RE-010-node115-nested-group-selection/README.md)
compares both wrappers’ FDE programs and 37-byte exception tables.
No writer, peer, data, vtable or whole-section identity credit.
No gate change. Next compare the remaining staking-link pair at
0x54f56c0 and 0x552bfd0.
