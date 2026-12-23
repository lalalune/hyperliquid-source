# RE-008 / #3926: Vec<(u64, Row128)>::dedup_by of a consensus map builder (1 window, 721 B)

Target: Linux x86-64 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only. The node and
the harness are never run.

## Observations (offline.log)

- 0x2318d90 (721 B, complete .eh_frame FDE) equals the harness alloc::vec::Vec::dedup_by instance outside
  its own relocation fields: 713 of 713 non-relocation bytes. Its 2 relocations are the jemalloc
  sdallocx GOT slot 0x64df4a0, decoded in node 115.
- Call site 0x2dafe8c in 0x2dafe60, the L1Map builder that sorts 128-byte rows (insertion sort / driftsort),
  calls this dedup, then bulk-builds a BTreeMap above 64 rows or keeps a VecDeque.
- Controls: 136-byte rows, dedup without the swap, and the String field moved to the end of the row each
  lose the window.

## Inferred, not proven by these bytes

- Row128 is a layout stand-in: u64 key, 120-byte value whose drop frees a String at row+0x18.
  The real row type is not named in the binary.
- Attribution consensus / rust-alloc follows the registered siblings 0x2318720 and 0x2318c50
  (same builder family).

## Method and limits

bodies.bin holds the harness body with every relocation field zeroed. No node bytes are copied into it.
Harness: cargo lib (roots.rs) + bin (main.rs), ThinLTO, codegen-units 8, jemalloc, as in
RE-008-node115-spot-meta-btreeset-u64-from-iter. The builder 0x2dafe60 itself is not compared or
registered here (the harness builder has its two cleanup landing pads in the other order).

Reproduce: python3 -B research/work-items/RE-008-node115-l1map-row128-dedup/verify.py --build
Controls: the same script with --controls.
