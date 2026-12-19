# RE-012 node 115 node-runtime drop glue, wave 19

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #3927.
Static analysis only: the captured binary is read as data.

**Result:** 3 compiled bodies equal 3 complete node 115 FDEs, 401 bytes, outside their four-byte relocation fields.
337 bytes are outside those fields and none differ. In every function the external destinations pair one-to-one with
those of the model, and the LSDA call-site tables are equal on both sides.

| address | bytes | role | model type | codegen units | component, dependency |
|---|---|---|---|---|---|
| 0x5a3e880 | 163 | result of a shared-pair-or-single message part, or an error | Result\<In3, anyhow::Error> | 4 | node-runtime, rust-core |
| 0x5a51780 | 107 | shared payload with an optional shared row list | Pair | 4 | node-runtime, rust-core |
| 0x5a4bb80 | 131 | optional large state followed by a named registration guard | Holder | 4 | node-runtime, rust-core |

All windows carry the rust-core dependency tag, because the code is core::ptr::drop_in_place glue that the compiler
generates. They are compared bytes, not first-party credit.

The model also builds the glue of the sibling types Pair2 (0x5a51340) and In2 (0x5a516f0). Both extents are already
registered from consensus packets (RE-012-node115-runtime-high-cache-pair and
RE-008-node115-consensus-arc-pair-enum-drop-bytes), so this packet does not list or register them.

## Method

The model directory is a small Rust crate with a lock file and a library crate up/. Its types were inferred from the
node 115 disassembly, then compiled with Rust 1.95.0, release, thin LTO and overflow checks. No byte of the bodies comes
from the target: verify.py copies each compiled body into bodies.bin with its relocation fields set to zero, and
compares the rest with node 115. offline.log ends with a survey of 1, 2, 3, 4, 5, 6, 8 and 16 units that lists every
body that differs at each count, and with the output of scan_terminate.py.

The payload types were read from the node 115 drop_slow functions that the glue calls through the GOT:

- 0x5a8d7c0 (slot 0x64e4f98) frees a 0x368-byte Arc payload whose drop can unwind. Model: ShU, a stand-in whose Drop
  may panic.
- 0x5a8b3e0 (slot 0x64e4fa0) frees an Arc of a vector of 40-byte rows. Each row holds an Arc at +0x20 that it releases
  through slot 0x64e4cb8. It has no landing pads. Model: ShQ = Vec\<Row40a>.
- 0x5a8e7c0 (slot 0x64e4cb8) frees an Arc of a byte vector. Model: ShA(String).

Layout and placement points that decide the bodies:

- **Crate placement removes the terminate pad.** In 0x5a3e880 and 0x5a51780 (and the already registered 0x5a51340 and 0x5a516f0) the cleanup path
  calls the row-list drop_slow through the GOT and goes straight to _Unwind_Resume, with no panic_in_cleanup pad. The
  model reproduces that only when the glue and the drop_slow instances are in the same crate, so module g1 lives in
  the library crate up/. In scratch builds with the same types in the binary crate, each of these bodies kept a six-byte terminate
  call; that variant is not committed. scan_terminate.py shows the same
  split in node 115: the cleanup calls through slot 0x64e4fa0 that end without a terminate pad all lie between
  0x5a3d000 and 0x5aab700, the text range of 0x5a8b3e0, and every such call elsewhere has one.
- In3 is an enum whose first variant holds two Arcs and whose second holds one. A null first pointer selects the
  second variant, and Result adds a byte tag at offset 0.
- Holder must be repr(C): the optional state comes first and the guard sits at +0x420. The state is a two-variant enum
  whose u32 tag at offset 0 carries the Option niche (value 2), so its variants hold no niche of their own. The guard
  Reg { name: String, module: &'static str } has its Drop in the library crate (node 115: 0x1570bf0, foundation code
  that formats the two strings and updates a global registry).

## What this does not show

- Type and field names are descriptive. ShU, BigA to BigD and the guard Drop body are stand-ins; their node 115
  functions are paired by position only.
- At 16 units the g1 bodies keep the terminate call; the survey lists every unit count that differs.
- scan_terminate.py matches one call pattern (mov rdi,reg; call _Unwind_Resume right after the slot call). It counts
  those sites; it does not prove why the compiler dropped the pad.

## Ownership

- 0x5a3e880: only caller 0x5a806f0, the gossip stream message handler (strings "gossip stream msg", "nv_stream_msg",
  "client block receiver closed").
- 0x5a51780: only caller 0x5a82670 (node/src/gossip_config.rs:103), three call sites.
- 0x5a4bb80: callers 0x5a546c0, 0x5a59a70, 0x5a3ded0 and 0x5a50a10 in the node-runtime text range.

## Reproduce

    python3 -B verify.py --check                      (committed bodies against node 115)
    python3 -B verify.py --build /path/dir --check    (also compile the model at the recorded unit counts)
    python3 -B verify.py --build /path/dir --survey   (all eight unit counts)
    python3 -B scan_terminate.py                      (terminate-pad split for slot 0x64e4fa0)
