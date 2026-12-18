# RE-008 #3926 · Does the signature map comparison inline tree traversal?

Consensus allocation, rust-core specialization. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c7571fdad1, original ELF VAs. Partial static comparison.

## Observations

[Batch 13](../RE-008-node115-consensus-identity-batch-13/README.md)
left 0x4e550e0 unresolved beneath map equality. The nested certificate
decision calls that map comparison at 0x595fe70. The map comparison
checks the two lengths at +24. For equal lengths it constructs two
iterators and calls the entry comparison at 0x4e08a0b.

The entry comparison tests tag 2 for two ring slices. The tree path
reads the count at +1022 and children from +1024. At +0x34f it computes
the key address at +800 with stride 20 and the value address at +8
with stride 72. The comparisons at +0x4f7, +0x527 and +0x536 cover
the 20 key bytes, byte 64 of the signature, then the two 32-byte
parts. The remaining seven bytes of the stride do not enter equality.
Four cold paths reference two navigate.rs Locations. There are no calls
to an external iterator step in this body.

The [existing relation and fixtures](../RE-008-node115-nested-certificate-decision/README.md)
cover the interpretation as ordered signature equality. Field names,
Rust types and original source order remain inferred. This packet
compares the compiled code only.

## Implementation and comparison

[build.sh](build.sh) reuses the MIT [batch 14 model](../RE-008-node115-consensus-identity-batch-14/source/consensus_types.rs)
after checking its manifest. In an ignored copy the large branch calls
entries.next() directly. This removes the forced out-of-line boundary.
The compiler chooses how to inline it. The original branch remains a control.

| Whole FDE, exclusive end | Raw equal | Outside RELA | Placed |
|---|---:|---:|---:|
| Iterator::eq_by 0x4e550e0..0x4e55813 | 1811/1843 | 1811/1811 | 1843/1843 |
| Map equality 0x4e08870..0x4e08a19 | 422/425 | 421/421 | 425/425 |

Two relocation-qualified, zero raw-equal and zero unmatched in the
four-unit direct build. Only the rust-core instance is new. The existing
map row receives no duplicate credit. [Objects](bodies.bin) concatenate
the unchanged symbol extents in table order. [Records](census.json)
include input and output hashes, FDEs, LSDA addresses and every field.
[Raw log](offline.log) includes all targets, variants and CFI bytes.

[census.py](census.py) uses ELF readers and Location checks from
[validator weight folds](../RE-008-node115-validator-weight-folds/census.py).
It follows the caller's PLT32 relocation to the exact object definition.
The eight callee fields alternate PC32 Locations and GOTPCREL unwrap
calls. It checks both sysroot path records, lines and columns, the
RELATIVE slot and the destination FDE start. Only those nine four-byte
fields with addend -4 are masked. Placement uses destination minus field
VA minus four, then requires byte equality. CIE bytes except personality
displacement, FDE range, augmentation size and CFI agree after excluding
trailing zero padding. Record links and relocated starts and LSDA pointers
are excluded. The callee's 28-byte LSDA matches. The caller has none.
One-byte truncations, extensions and all 2,268 low-bit flips are rejected.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Run at
the repository root. No external dependencies beyond the compiler sysroot
and the local hardfork model. ThinLTO, PIE, opt-level 3, inline threshold
225 and overflow checks. Two builds of each variant. No captured or
compiled probe execution.

```sh
d=research/work-items/RE-008-node115-signature-map-equality
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" > work/signature-equality-replay.log
cmp "$d/offline.log" work/signature-equality-replay.log
```

## Limits

With the old call boundary the callee is 649 bytes. With direct dispatch
and two units the length is 1,843 but 557 unmasked bytes differ starting
at +0x35. Both controls still match the caller outside its relocation.
This configuration does not replace batch 14. The other compiled functions
are outside this claim. No new signature verification, complete unwind
runtime, whole link, denominator or gate claim. Next isolate iterator
sharing that keeps the tree step outlined in signer collection while
allowing this equality specialization to inline it.
