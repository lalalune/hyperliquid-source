# RE-002 node 115: futures Map drop guards (niche tag test, tail jump to the payload drop glue)

Status: **4 windows, 41 bytes, relocation-qualified** (bytes equal outside the one conditional-jump rel32). Dependency rust-core
(drop glue). 2 candidates rejected because their jump targets are not registered yet.

## Observed (offline.log)
- 0x15dfb30, 0x2dfa580: cmp dword [rdi],2; jbe rel32; ret (10 B). 0x1731270: the same with 8.
- 0x15ddff0: cmp byte [rdi+0x68],2; jne rel32; ret (11 B).
- Each is exactly one .eh_frame FDE and the drop slot of an R_X86_64_RELATIVE vtable (sizes 504, 128, 344, 112).
  The first method of the vtables of 0x15dfb30 and 0x2dfa580 is a registered futures-util Map poll window; the other
  two first methods (0x1715980, 0x1607640) are not registered, so their Map shape is inferred from the code only.
- The jump targets are registered drop-glue windows: hyper ProtoClient (0x15db000), axum Response Body (0x2de29f0),
  hyper Lazy Client connect (0x172fd50), hyper Pooled PoolClient (0x15d9d30).
- Rejected: 0x2abe9d0 (target 0x2aa35a0) and 0x2ab3ea0 (target 0x2a9a390), targets unregistered.
  Since 2026-12-23 0x2aa35a0 has a window (node115-hhinst-2aa35a0), so 0x2abe9d0 is an open candidate; it has no window here.

## Rebuilt
build.sh compiles guards.rs with rustc 1.95.0 (opt-level 3, one codegen unit, PIC, --emit=obj).
- Map over Map over a repr(u32) payload enum puts both Complete states in the payload tag (3 and 4 for three payload
  variants, 9 and 10 for nine), so the outer drop becomes tag <= N; jbe payload drop. This matches a two-layer map
  (for example futures map_ok or map_err over a map); which layering #115 uses is **not known**.
- One Map over a struct whose only niche is a bool at +0x68 gives cmp byte [rdi+0x68],2; jne. Vec/String fields are
  wrapped in MaybeUninit so the bool is the largest niche, and the payload drop is big enough to stay out of line.
- The payload types in guards.rs are stand-ins with the same tag layout, not the #115 types.

## Selection rules (guards.py)
Exact FDE extent; equal bytes outside the rel32; a RELATIVE vtable slot with a plausible size and alignment; the jump
lands on the start of a registered window whose label names drop glue. Component comes from the window of the
vtable's first method, foundation when that method is unregistered.

## Reproduce
    bash research/work-items/RE-002-node115-futures-map-drop-guards/build.sh work/futures-map-drop-guards
    python3 research/work-items/RE-002-node115-futures-map-drop-guards/guards.py build work/futures-map-drop-guards/guards.o
    python3 research/work-items/RE-002-node115-futures-map-drop-guards/guards.py verify
