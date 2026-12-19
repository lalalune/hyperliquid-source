# ParentVaultState pretty JSON pair

Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Run `python3 research/work-items/RE-010-i3925-pvs-pretty/verify.py`
from the root with Capstone and Rust 1.95.0 including the Linux target.
Use --emit to regenerate. The offline build copies the
[pretty pair harness](../RE-008-node115-staking-pretty-json-pair/harness/)
and substitutes two u64 fields for the maps. The probe name is incidental.

The [pvs wrapper](../RE-009-node115-compact-pvs/) at 0x5670e50 writes
the three-byte key and calls 0x5b064c0 at 0x5670eaa. The child passes
mptc and ptc in [vault order](../RE-010-i3925-vaults-json-pairs/)
with pointers at offsets 0 and 8 to 0x5093e30. That entry calls
0x4dfe400. The model establishes the wire keys and word layout only.

242/274 bytes agree directly and 238/238 outside nine placements.
Check both compiler literals, both numeric calls, the trailing helpers,
dynamic slots and serde_json/src/ser.rs 2022:9. Test a bit flip at
each offset. The previous map pair at 0x5b07530 differs at fixed
offsets 90, 117 and 131. Only the child receives credit.
