# RE-002 · #11364 · foundation · small-map assignment cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. Can a Rust object
reproduce the exception table of the reset at ELF VA 0x2db0a10?

## Evidence

The pinned RE-002-i11364-unwind-join/open.tsv row says no-result (36, 12).
The current catalogue supersedes its text status. The foundation-smallmap-reset
window already places the 98-byte body via RE-002-i11390-rust-alloc-relocations-wave1.
Data coverage shard 05 covers the header and all three frame fragments.
No data-coverage shard intersects [0x281488,0x281494). Only those 12 LSDA
bytes are proposed for future registration.

MIT probe.rs and original.log are unchanged copies of probe.rs and offline.log
from research/work-items/RE-001-i3906-smallmap-reset. Its records.json
(SHA-256 83baa52521376d44c7392871d2ed91fce5243557f3d60e559dc387eeea2f6172)
supplies the three text destinations and caller site 0x28cec84. That packet
already described the landing pad. This replay adds a compiled table comparison.

## Reproduce

From repository root on macOS arm64 with Python 3.12.14, pyelftools 0.33,
rustc 1.95.0 (59807616e), installed Linux x86-64 std and rustup proxies on PATH.
The replay only compiles objects in temporary directories. No linking or node execution.

```sh
d=research/work-items/RE-002-i11364-115-remaining-11364
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$d/replay.py" | diff -u "$d/offline.log" -
objdump -d -Mintel --start-address=0x2db0a10 --stop-address=0x2db0a72 artifacts/node/115/hl-node
```

GNU objdump 2.47.20260726 was used for inspection. offline.log retains
commands, raw sections and object hashes. Explicit ThinLTO on this lib build
gave 123 text, 48 FDE and 32 LSDA bytes, unlike the original staticlib recipe.
A single-unit opt-3 lib trial also missed (242 text, 24 LSDA).
An exploratory outlined tree destructor at opt 2 matched the LSDA but
reordered the load and shift. The retained four-unit default lib build uses
the unchanged source and repeated byte-identically.

## Observations

Header entry 0xbee02c selects the 36-byte FDE at 0x11a3b8c for
[0x2db0a10,0x2db0a72). The zPLR CIE is at 0x103d604. Object PC32
relocations at FDE +8 and +17 bind .text.second and .gcc_except_table.second.
The entire latter section matches raw (12/12, no mask or relocation).
The first row covers [19,24) with pad +68 and action zero. The second
covers [24,98) with no pad or action. The indirect release at +38 therefore
lies outside the protected tree call. The stores at +44 and +68 install
the same empty value before return and resume respectively.

Text is 86/98 raw and 98/98 after PLT32 +20 to 0x2474870, GOTPCREL +40
to slot 0x64df4a0 and PLT32 +94 to 0x63f0a50, all addends -4.
CIE is 28/32 raw and 32/32 placing +19 at the observed personality
reference slot 0x64efa28. The source FDE is 40 bytes, an extent mismatch.
Its last four bytes are zero DW_CFA_nops at object end. Removing those
and recomputing length, CIE distance and both PC32 fields at target VAs
gives 36/36. No raw FDE credit. All 182 one-bit changes, one per object
byte across these four slices, were rejected.

## Inference and limits

Assignment to an empty list explains the duplicated cleanup stores. The
probe establishes a compatible build, leaving original types, exact build
flags, helper bodies, personality resolution and whole-ELF identity open.
No registration or gate change. Next check the personality slot against
the linked dynamic relocation and its pointee.
