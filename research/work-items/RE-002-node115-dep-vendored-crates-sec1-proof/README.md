# RE-002 #3929 sec1 point tag diagnostics on node #115

Linux x86-64 ELF SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. ELF virtual addresses,
exclusive ends. Can an upstream point tag instantiation explain both
registered Error Debug bodies including all their reference fields?

## Coordinator candidates

Keep foundation / vendored-crates and the two existing IDs in
[offline.txt](offline.txt). The packet changes no registry or gate.

| FDE | Prior equal | New object equal | GNU ld equal | Switch | DER helper |
|---|---:|---:|---:|---|---|
| 0x16a1ba0..0x16a1d38 | 364 | 364 | 408/408 | 0x47bd4c | 0x16a25c0 |
| 0x5c0bca0..0x5c0be38 | 386 | 363 | 408/408 | 0x942590 | 0x5c39290 |

The verifier rechecks the [wave 4](../RE-002-node115-thinlto-wave4-census/census.json)
and [peer](../RE-002-i3929-vendor-wave3-peer-relocations/comparison.json)
source slices, hashes and every registered difference. The second prior
result already included peer predictions. Net improvement over registered
comparisons is 66 raw-equal positions across 816 existing bytes. No new extent.

## Observations

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[build provenance](../RE-002-build-provenance/provenance-115.json) agree
with one unversioned marker at file offset 0x44b9f5. Three caller sequences
pass invalid tag, length 11, an error reference, a Debug vtable and
point.rs 193:37 to the same indirect call. See the
[ethers-core caller](../RE-002-node115-dep-vendored-crates-ethers-core-proof/README.md)
and [P-256 callers](../RE-002-revm-p256-edges/README.md).
The method at +24 of each (0,56,8) table identifies the destination via
R_X86_64_RELATIVE. The probe's own tag object connects its vtable to the
sec1 formatter via R_X86_64_64. Its standalone tag function differs from
the inlined caller contexts. It receives no comparison credit.

The linker inputs use no displacement from either compared function.
The four object PC32 switch addends imply arm offsets 32,154,104,129.
Each exact destination vector identifies one aligned table in .rodata.
The caller message ends immediately before the contiguous Crypto,
PointEncoding and Version strings. Asn1 occurs once. Core ThinLTO
definitions identify punctuation by the unique comma/newline and
parenthesis cluster and the closing parenthesis before the adjacent
formatting diagnostic. The remaining shared data symbol resolves by
its 48-byte table layout and three independently registered PadAdapter
methods, whose target hashes are checked. This supplies all five data
fields left open in the prior P-256 analysis.

Among indexed 221-byte FDEs exactly two agree with the compiled helper
outside its eight disp32 fields and reference Error, kind and position.
Use the nearer one per formatter. GNU ld resolves ten PC32 and two PLT32
references per body, all addends -4. The two linked tables also agree
byte for byte. The final comparison excludes zero bytes. Actual .eh_frame
ranges bound the bodies. Static traversal reaches all 105 instructions
per formatter with the four switch arms, returning calls and indirect
tail exits. The log records object and linked hex, field offsets,
destinations, little-endian bytes and controls. Numeric ELF relocation
types 2, 4 and 9 denote PC32, PLT32 and GOTPCREL.

## Inference and limits

The small MIT probe retains EncodedPoint<U32>::tag from crates.io sec1
0.7.3 (Apache-2.0 OR MIT, archive SHA-256
`d3e97a565f76233a6003f9f5c54be1d9c5bdfa3eccfb189469f11ec4901c47dc`).
Cargo.lock pins the probe including der 0.7.10. Default features plus
std, release overflow checks and ThinLTO suffice. An exploratory non-LTO
library build also enabling pkcs8 emitted 168 bytes. Multiple settings
changed, so the mismatch cannot isolate a flag. No local fork is needed
for these windows. Original versions, feature unification, private edits
elsewhere and the original graph remain unknown.

The linker scripts model selected placements only. Core imports use
absolute symbol definitions. Only Asn1 in the merged constant pool is
assessed. Other sections go outside the comparison, with unresolved
externals ignored there and unwind sections discarded. An initial link
of the probe unit alone failed on hidden imports. The replay supplies the
binary's saved ThinLTO units. All formatter references are checked explicitly.
No helper, caller, unwind, data coverage or whole-image credit is requested.
A remaining check is independent placement of the DER helpers' own fields.

## Evidence

Change types: non-ui

Test results: From repository root with cached locked crates and the #115
FDE index, run the following offline. The build script limits Cargo to two
jobs. Neither the capture nor the probe is executed.

```sh
set -eu
p=research/work-items/RE-002-node115-dep-vendored-crates-sec1-proof
bash "$p/build.sh"
python3 "$p/verify.py" >work/sec1-replay.txt
diff -u "$p/offline.txt" work/sec1-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: each corrupt switch with bit zero flipped in word zero
fails the arm check. Relinking against the other qualifying DER helper
changes all eight call-field bytes and nothing else in each formatter.

Runtime logs: [static offline results](offline.txt). No runtime claim.
