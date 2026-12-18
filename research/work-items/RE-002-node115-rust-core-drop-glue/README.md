RE-002 · node #115 drop glue rebuilt from layout-equivalent Rust types
=====================================================================

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is never executed.

What this packet shows
----------------------

73 complete `.text` FDEs (8,716 bytes) equal compiled `core::ptr::drop_in_place` bodies from
[probe/main.rs](probe/main.rs) outside 280 relocation fields; 7,699 bytes are raw-equal. 65 of the
functions are on the `rust-core-p04` part list. The others (0x22f98a0, 0x2304690, 0x2304f30, 0x2439fc0, 0x51c3020, 0x59453e0, 0x594daf0, 0x594e080) are further copies of shapes rebuilt
here. Six more matched functions, 0x29e1400, 0x29e2370, 0x29e5fb0, 0x29e6120, 0x2ab1c00 and 0x5c73130, were registered by other shards first and are not claimed. `records.json` lists every window, its probe symbol and one outcome per relocation field.

The probe types reproduce **layouts**, not the original source types. Each type was written from the
disassembly: field offsets, niche and tag encodings (Vec capacity niches, a u16 tag with 0x1a2 values,
u32 and byte tags), element sizes and drop order. Real standard-library types are used where the code is
theirs: `Vec`, `VecDeque`, `BTreeMap` (node sizes taken from the `dying_next` copies), `String`,
`Option<Box<[u8]>>`, `std::fs::File`, `NonZeroU128` and the in-place collect guard. The window labels
describe the layout; they do not name owner types that the bytes cannot show.

How callees are handled
-----------------------

Fields the glue calls but does not own are stand-ins: a leaf type whose `Drop` calls a function named
`n115_<address>`. Three forms make the compiler emit the same call: a function defined in the same unit that
may unwind (direct `call`, landing pads kept), one that cannot unwind, and an undefined symbol reached through
the GOT (`call [rip+slot]`), as the node does for `Arc::drop_slow` and similar functions in other units.
Arc fields use a stand-in with the standard release decrement and acquire fence. The allocator is a
`GlobalAlloc` calling `_rjem_sdallocx` with tikv-jemallocator's flag rule.

Outcomes per relocation field (from `tools/packet.py --check`):

| Outcome | Fields | Meaning |
| --- | ---: | --- |
| equal | 152 | probe callee or data equals node bytes at the destination (allocator, imports, panic helpers, data) |
| stand-in | 108 | the probe calls `n115_<address>`; the detail says whether the destination (through its GOT slot) is that address or another function |
| registered | 20 | the probe calls `BTreeMap` `IntoIter::dying_next`; the destination is a registered wave 20 window with that label. Our copies differ from those only in register choice and block order |

Stand-in names come from the first copy of each shape. In copies (for example 0x4355410 and 0x2c91130)
the destination is a different function, and the record says so. The bodies are equal, so the shape
is the same, but the callee identities in those copies are not established here.

Not reproduced (negative results)
---------------------------------

Probe types for these shapes are kept in `probe/main.rs`. Their compiled bodies did not equal the node:

- 0x29f19b0, 0x29f1080, 0x29e1900: `Option<std::backtrace::Backtrace>` and two structs holding one. The
  node inlines the Backtrace glue and calls `Vec<BacktraceFrame>::drop` out of line; our builds do the reverse.
- 0x29e5e80: an enum whose variant is chosen by a 128-bit zero test. Five layouts were tried (Z5 to Z9); rustc
  picked a byte tag each time.
- 0x2931280: VecDeque of 80-byte rows. Our body keeps the capacity in a register; the node reloads it.
- 0x29e93f0: job with a boxed panic payload. The node inlines the box free into the landing pad.
- 0x2a93f30: equal except that the node has three separate `panic_in_cleanup` calls; ours has one.

Reproduce
---------

    bash build.sh OUT
    python3 -B tools/packet.py . --rebuild --objects OUT/objects
    python3 -B tools/packet.py . --check

`build.sh` uses rustc 1.95.0 with ThinLTO, opt-level 3 and overflow checks, for 1 and 16 codegen units.
`offline.log` is the raw output of these commands. `tools/relobj.py`, `relnode.py` and `relmatch.py` are
the shared rust-core matcher. `tools/packet.py` is from RE-002-node115-rust-core-insertion-sorts, extended
with the stand-in and registered outcomes.
