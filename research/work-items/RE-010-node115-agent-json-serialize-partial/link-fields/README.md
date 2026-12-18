# RE-010 #3914 · MainAgent and ExtraAgent linker references

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The partial pretty-JSON probe failed with `non-operand drift` on
`d683f70021730c49f0e7d36a35607805d9c864c4`. The linked probe moved the literal
block by −32 bytes relative to both callers. All ten GOT displacements and all
six location displacements moved by +512. An ordinary release link and one
with saved compiler objects produced identical executables. Neither ELF was run.

## Observations

The two FDEs at 0x3be9170 and 0x3be99b0 use the same eight destinations.
The table gives signed disp32 field offsets from the caller start, in decimal.
Only the memcpy field has a different probe offset, shown after the slash.

| Reference | Main | Extra | #115 address | Relocation result |
|---|---:|---:|---|---|
| memcpy | 353/355 | 422/424 | 0x64df508 | GLOB_DAT memcpy |
| Error::syntax | 505 | 523 | 0x64e0b08 | 0x5c54800, 121 bytes with LSDA |
| panic | 574 | 638 | 0x64df730 | 0x1680e60, 18 bytes |
| add overflow | 692 | 756 | 0x64df520 | 0x1681da0, 25 bytes |
| sub overflow | 705 | 769 | 0x64df848 | 0x1681e40, 25 bytes |
| serializer location | 563 | 627 | 0x6493ad0 | ser.rs line 664 column 42 |
| add location | 686 | 750 | 0x64787e0 | ser.rs line 2022 column 9 |
| sub location | 699 | 763 | 0x64787c8 | ser.rs line 2032 column 9 |

Names for internal target functions are inferences from matching call sites,
FDE lengths and linked probe symbols. All three location records point via
RELATIVE to the same serde_json source path at 0x449ad3. The live link uses
the vendored 1.0.154 path. The retained ET_REL rows distinguish GOTPCREL (9)
from PC32 (2). The verifier checks the instruction prefixes, section ranges,
one dynamic relocation per slot, exact imports or internal extents, location
records and shared destinations before allowing one displacement change per
group across both callers. The other code bytes still have to match the saved
snapshot outside the previously identified fields.

## Replay and limits

From the packet directory run `python3 -B verify.py`. To examine the object
records, run `cargo +1.95.0 rustc --locked --offline --release --manifest-path
harness/bin/Cargo.toml --target-dir "$scratch" -- -Csave-temps` with a fresh
scratch directory. Inspect the two agent_tracker serializer relocation sections
using `readelf -Wr` on the saved release objects. From the repository root run
`python3 -B tools/run_tests.py --only test_l1_shared_agent_json_serialize_partial_115.py`.

The tests change all 16 target fields, six location coordinates, the memcpy
addend, the 16 individual probe shifts and two non-operand bytes independently.
Original body.bin and records.json remain unchanged. The register and reload
differences still produce 57/11 and 20/16 strict and label-masked difference
lines. This packet remains partial and claims no additional window or gate.
