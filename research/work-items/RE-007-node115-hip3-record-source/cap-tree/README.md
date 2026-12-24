# RE-010 #3920 HIP-3 tree-backed asset caps

dex-registry, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 89df23d4ac8895ac5c4833c5959f2e13c7e24b18. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The original write_asset_caps rejects a nonempty tree
without a resolver. The new write_resolved_asset_caps in
src/node115-hip3-disabled-record/associations.rs accepts immutable node
images and preserves the ring path. tests/cap_tree.rs exercises both APIs.

The schema-rings packet establishes +0x30. At 0x2ce953e the RIP operand
points to asset_to_oi_cap. The high-bit sentinel selects root, height
and count at +8, +16 and +24, suppressing count on a null root.
0x2ce9627 calls 0x220ad20. The non-ring call at 0x220aec3 reaches the
complete cursor FDE [0x2388170,0x2388380). Remaining count gates descent
at +0xc0. The parent at +0 and u16 index at +0xb8 select a separator
below the parent's count at +0xba. The next subtree uses +0xc8+8*i.
0x2388331 returns pointers +8+8*i and +0x60+8*i, implying eleven
slots in each column. At 0x220aec8 and 0x220aed6 those pointers become
RCX and RDX respectively for 0x227d5c0 (value in RCX, key in RDX).
The ordinary pair writes array(2), then each qword via 0x22985f0
and 0x2293fe0 to 0x25e9c70. The test oracle uses the independently
validated ring path plus a literal width-boundary example.

## Reproduce

Test results: From root run
`bash research/work-items/RE-007-node115-hip3-record-source/cap-tree/replay.sh`.
Rust 1.95.0, Python 3.12.3, Capstone 5.0.7. Two locked offline release
builds agreed. All 17 tests, formatting and Clippy passed. Also ran
python3 -B on parent verify.py and bash on each of the nine sibling
replay.sh paths listed in the log before refreshing both live pins.

Runtime logs: [Offline replay](offline.log) includes six complete FDEs.
All 154 comparisons (11 root occupancies x 7 leaf occupancies x 2
modes) agreed, including array16 and ring wrap. All 77 broken child
indices, 188 short leaves, three damaged headers and five invalid
count/height cases were rejected. These are defensive checks for
synthetic inputs. Valid ordering is assumed. Discard partial output
on failure. Height below 32 and u32 lengths only. No native execution,
buffered paths, allocator or unwind claims. No masks, compiled API
identity, new registration or gate requested. The cursor is already
credited as node115-w20-sysroot-mono-2388170. Next compare a typed
ThinLTO instantiation and its panic location data.
