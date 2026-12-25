# RE-004 #3908 | Decimal96 caller placements for assets

Linux x86-64 node #115, ELF image VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `572e03b117fd1e41787b7f2e5fb08e672868310d`.
This packet adds only a focused build, verifier, replay driver and records.
It asks which fields in the two registered action-wire callers of the assets
normalizer can be predicted without using their linked operands.

## Source and scope

The sole Rust unit in src/node115-decimal96-normalize is no_std lib.rs.
normalize_parts computes the coefficient and flags, and observed_words
projects them into the four stack words. Cargo.lock contains only this crate.
Its existing three tests cover 9,856 frozen vectors, zero and reserved flags,
scale exhaustion and high limbs. The original RE-004-node115-decimal96-normalize
packet establishes the arithmetic cut 0x3be4c25..0x3be4d57, including an
interleaved error block outside the scalar path. We check both cut and
enclosing FDE digests. The zero branch reaches the flags store at 0x3be4d3a.
The formatter receives rsp+0xb8. The later scaler receives mode 0 and 8
digits. The log resolves all three parser, formatting and scaling slots.

The generated seed list is empty. The catalogue has no enclosing converter
window. The RE-002-i11389-p20-decimal-display packet already compares the
formatter. RE-005-i3912-twap-convert reports the caller destinations and
masks ten fields. We reuse its real Rust sources and ABI probes, with the
locked RE-010-alt-action-deserializers harness dependencies at the base above.
build.sh adapts the matched builds to two jobs and skips unrelated variants.
The synthetic error layout and decimal::scaled probe establish caller shape
only. The normalizer is tested separately. No original Cargo graph, converter
ABI, parser behavior or whole-function converter match is inferred.

## Independent predictions

verify.py reads the indexed .eh_frame records directly, checks the CIE back
references, PC-relative starts and extents, decodes complete caller, peer and
converter ranges, and checks local jump destinations against instruction
boundaries. It reads real STT_FUNC symbols and RELA records from fresh Rust
objects. offline.log contains the unmodified symbol hex and relocation names,
types, offsets and addends. Types 2, 4 and 9 denote PC32, PLT32 and GOTPCREL.

The inference is that adjacent TWAP siblings in each group share their
literal and alias allocation. Distinct copies exist elsewhere. The two
RIP-relative LEAs in each **separate** peer supply candidate addresses.
The compiled TwapWireSerde bytes and every string in the object's 12
R_X86_64_64 table entries must agree with the linked RELATIVE addends,
order and lengths. The sole indirect call in each peer must reference the
unique GOT RELATIVE for the digest-bound 0x3be4ba0. These constraints give
the following predictions before inspecting either corresponding caller body.

| Caller | Peer | Literal +23 | Table +30 | Decimal slot | Verified before → after |
|---|---|---|---|---|---|
| 0x292b300 | 0x292b470 | 0x5ffe06 | 0x6440a88 | +137 → 0x64e4d00 | 341 → 353 / 361 |
| 0x3c4b690 | 0x3c4b540 | 0x7bc409 | 0x6476a60 | +122 → 0x64e4d00 | 320 → 332 / 340 |

For each of six fields the signed value must equal destination minus four
minus field VA. No code is rewritten. Raw equality remains 342 + 320 = 662
of 701 bytes, with 39 raw differences. The six predictions explain 24 of
those differences. Only 16 bytes remain masked, including one coincidental
equal byte. Each caller rejects reversed first aliases, first and last byte
corruption and one-bit corruption at each predicted field in a private input
copy. These controls run independently of the whole-artifact digest check.

For coordinator review, narrow the masks on node115-aw-twap-convert-292b300
and node115-aw-twap-convert-3c4b690 only. No new window or gate credit.
The open PLT32 fields are +51/+346 and +51/+331 respectively. Their observed
callee FDEs are logged. Independent placement of the deserializers and custom
error routines, their differing probe sizes, and unwind/LSDA identity remain
open. Data evidence is local to these peers and does not establish global
link order.

## Offline reproduction from repository root

```sh
p=research/work-items/RE-004-node115-part-assets-08-proof
make doctor
make verify
bash "$p/replay.sh" > work/a08-final.log
cmp "$p/offline.log" work/a08-final.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Run the focused commands independently if global verification fails.
Doctor passed. On the tested base make verify stopped at verify_packets
with a digest mismatch for src/node115-agent-erase-state/nonce.rs.
An earlier checkout f7af0efa5b failed on ../../../tools/node115_lu_bintableinit_caller_6sites.py.
Neither file is changed here. replay.sh records versions, performs the static
comparison and runs the release library tests offline. Only project Rust
tests execute. Build logs stay under ignored work/.
