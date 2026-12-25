# RE-004 #3908 · Asset state and default tier in one Rust object

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 610b36f0368691c63a13111c3b6f93b916c4a18b. Static comparison and
synthetic Rust tests only. No captured execution.

## Reproduce

From the repository root run
`bash research/work-items/RE-004-i3908-b9-price-band-and-average/state-tier-placement/check.sh`.
The script checks the b9 inputs and sibling average-placement reader,
copies the MIT harness under work, applies the four explicit substitutions,
then builds twice with separate Cargo target directories, locked offline
ThinLTO and rustc 1.95.0 save-temps. Only after comparison does it append
the cases for cargo test. The allocator emits two cfg warnings. result.log
records versions, hashes, source object disassembly and both placed and
original ELF bytes. The historical b9 packet and live crates are unchanged.

## Evidence and comparison

The parent recorded a 411-byte near miss for the helper. The separate
perp-and-spot-meta-wave2 reconstruction demonstrated the low-byte clamp.
Here the same object must supply the complete caller and its directly
referenced local definition. The target at 0x420adff loads an unsigned
mode byte at metadata +28. The branch at 0x420aef1 tests the whole byte.
Use u8 and a nonzero test to cover mode 2. At 0x420aee1 a dword load at
tier +24 feeds a low-byte compare against 20 and a zero extension. Higher
bytes are ignored. The width of that load alone cannot establish the
original Rust field type. Empty tiers use 3. The isolated arm zeros +8.

The call at 0x447228a resolves via 0x64e7b48 to the state FDE. On a miss
0x42052c8 calls the default FDE. Its start comes independently from
0x4204f5f. Other callers supply the search destination, margin table slot
and unwrap path. Validate every field against the instruction and RELA
type, then apply S+A-P with no target displacement input. Verify the
metadata record suffix and the relocated source path separately.

## Results and limits

* [0x42051d0,0x420536a) improves from 397/410 raw to 410/410 placed.
* [0x420adb0,0x420af49) improves from 397/409 raw to 409/409 placed.
* Two equal objects, zero masks, 819 byte changes and seven displaced
  destinations rejected. One Rust test covers 48 map, mode and tier
  combinations including empty, 19/20/21, 256 and 263. Each checks the
  default row, a stored row bypassing invalid metadata and the panic
  when the invalid key misses. These probe local behavior only.

Upgrade candidates node115-fp-i3908-b9-assets-42051d0 and
node115-i3908-b3-assets-perp-default-leverage-420adb0. No new extents
or gate. The margin table destination resolves to 0x3c43150, but tiers
still uses a stand-in map. Search, panic and table implementations,
runtime validity of synthetic rows and final linked identity remain open.
Next compare the margin table return layout against the +16 map read.
