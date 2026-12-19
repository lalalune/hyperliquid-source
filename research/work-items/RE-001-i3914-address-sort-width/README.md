# RE-001 #3914 · Address width across the sort cutoff

Static Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
L1-shared / rust-alloc. The earlier RE-001-round-5348cf0 census
documents the linked Rust 1.95.0 section at 0x5ab00 and the proposed
registration. The target was absent from the current registry.
Replay its pinned compiled_hex, preserving all link displacements.

| Count | Path | Width evidence |
|---|---|---|
| 0 | Branch to 0x5348de4 | No leaf |
| 1 | Fall through to 0x5348d5c | Skip both sorts |
| 2 through 20 | Direct call at 0x5348e2d | Two 20-byte lengths and two opposite cursor steps |
| 21 and above | Indirect call at 0x5348e54 | Slot 0x64e0e68 resolves to 0x152d5e0, which sets ECX to 20 |

Both sorts return to the same 232-byte leaf allocation. The collector
forms its end pointer with five times the count scaled by four. The
normal release and unwind release compute four times capacity then
multiply by five. These checks distinguish address width from node
size. No inference about ballot meaning or original source identity.

The 421-byte alternative fails extent. The complete 412-byte FDE
at 0x5348cf0..0x5348e8c agrees at 379 raw and 376/376 stable bytes.
Resolve all nine recorded fields on both sides, preserving the section
addend 161244 at +318. Reject one mutation at every byte. No sort,
helper or caller credit. No target execution.

From the checkout root with the pinned index and Capstone

    a=research/work-items/RE-001-i3914-address-sort-width
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_address_sort_width_115
    python3 tools/byte_window_overlaps.py

Initial registration used verify.py --emit followed by make catalogue.
