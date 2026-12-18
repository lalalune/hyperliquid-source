# RE-010 · Timed and recording wrapper relocations, waves 3–6

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `80a8444d9dea58c09c54b5bc3275aa60c702ea3a`. Static analysis
and offline Rust 1.95.0 builds only.

The original four fresh-build checks failed at the report comparison.
All four compiled blobs and all four offline logs reproduced byte for byte.
The [replay](replay.log) records the two differing field offsets for
each FDE and the SHA-256 of each report before and after compilation.
The account wave 1 check already accepted the same change across 52
records. Its verifier and both waves of earlier evidence remain unchanged.

Across 62 wrappers in waves 3–6 the only change was the final LLVM module
number, 16127630586317816639 to 10626539269407320459. Two references
change together in every wrapper. Their complete symbol stems, including
the Rust hash and anonymous data identifier, are identical. For each
four-byte field with addend -4, add the signed displacement to the VA
immediately after the field.

* The PLT32 call to the IndexMap hash helper reaches the FDE
  0x4717440..0x47175ab, with unwind record 0xef9fc0.
* The PC32 LEA reaches 0x6493b30. The unique R_X86_64_RELATIVE entry at
  0xc61c8 supplies pointer 0x449ca9. The 57-byte file name ends in
  `z_vendor/indexmap/src/map.rs`. The location is line 762, column 26.

The original one-space JSON representation must round-trip exactly.
The comparison then uses wave 1's existing two-space report check.
It requires a consistent one-to-one mapping, including stable modules,
and accepts the old module only in relocation symbol suffixes. A changed
role, split or merged module, malformed or overflowing number, changed
body hash, field offset, target or unrelated JSON difference fails.
The verifier still compares the complete source blob and offline log.

Waves 3–5 agree for all 119,214 bytes outside relocation fields.
Wave 6 remains partial at 0x54f56c0 and 0x552bfd0. Each still has the
same 19 differences. Both remain unregistered. No mask, target,
historical report, coverage or ownership changes. This comparison
does not determine what caused the module identifier to change.

## Reproduce

With the locked dependencies cached, from the repository root in Bash

```sh
export CARGO_NET_OFFLINE=true
P=research/work-items/RE-010-node115-timed-recording-wrappers-wave
for i in 3 4 5 6; do
  (cd "$P$i" && sha256sum -c MANIFEST.sha256)
  python3 -B "$P$i/verify.py"
done
python3 -B -m unittest -v tests.test_action_dispatch_timed_recording_account_wrappers_wave1_115 \
    tests.test_action_dispatch_timed_recording_wrappers_wave{3,4,5,6}_115
```
