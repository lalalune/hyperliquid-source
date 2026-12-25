# RE-004 #3908 assets · spot band through reference precision

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ff5e421485d5571a5fc87b7394bbd80e8a83864f`. Static ELF VAs.
All changes are confined to this packet. No gate requested.

## Reproduce

From repository root with Linux x86-64, rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7 and the parent vendored build prerequisites:

```sh
q=research/work-items/RE-004-i3908-b9-price-band-and-average/reference-chain
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/build.sh"
objdump -d -Mintel --start-address=0x3c49360 --stop-address=0x3c49433 artifacts/node/115/hl-node
```

The script verifies the parent manifest, assembles independent Rust in an
ignored working copy using prepare.py, and builds twice with the parent lock,
ThinLTO, release overflow checks and saved object files. It uses the sibling
side-band-placement/compare.py ELF reader. Only local Rust tests execute.
The log contains stdout with blank lines removed. Object hashes are diagnostic,
while the two bodies and their relocation records must agree between builds.

## Evidence

At 0x3c49361..0x3c49377 the token count at +40 guards both zero and
out-of-range indices. The pointer at +32 selects rows of stride 344.
The byte at row zero +73 minus the indexed byte at +72 branches on borrow
at 0x3c4938a. The bit tests through 0x3c4940a implement checked decimal
powers with a final unsigned multiply and overflow test. Interpreting the
bytes as quote wei and base size precision follows the metadata layout.
The parent caller's constant-one stub would reject buy 120 and accept
sell 79 with precisions 8 and 6. The integrated caller uses 100, accepts
120 and rejects 79. Tests also check 121, 80, all 256 nonnegative gaps
against decimal string parsing, 255 negative gaps, empty metadata and
both bypasses. Panic origins are checked statically via file, line and column.

## Implementation and comparison

result.log retains complete compiler, placed and target bytes for both
.eh_frame extents. The caller's reference relocation names the same compiled
symbol checked at the destination of slot 0x64e7168, independently witnessed
at 0x3c488fa. The helper uses the two panic slots from 0x50bea5f and
0x50bea7f. The three Location tuples resolve uniquely by relocated path and
payload. The caller uses the separate 0x3c0fad5 witness for duplicate 590:25
records. Other witnesses are logged with their containing FDEs.

## Results and limitations

Upgrade candidate node115-fp-w7-assets-3c49360 moves from 187/211 to
211/211 after six PC-relative placements. Caller [0x3c0fe80,0x3c0fffb)
retains 379/379 after nine placements (344 raw). No masks or new extent.
All 590 single-byte flips and 15 shifted destinations fail equality.
The comparison places individual sections, without claiming a linked ELF.
Search and panic implementations, exception metadata and broader asset
identity remain open. Next check the adjacent raw-price conversion with
its indexed f64 table and shared precision failure paths.
