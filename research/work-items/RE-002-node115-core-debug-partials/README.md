RE-002 · node #115 `Debug` partial windows rebuilt: AddrParseError and four derived enum formatters
===================================================================================================

- Component ID: rust-core dependency code (issue 11390, part of 3929); owners per window below.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  The captured binary is never executed.
- Claim status: observation for the byte comparisons and target facts; inference for owners and for the
  stand-in field types. Partial for #11390: no gate change.
- Scope: six complete `.text` FDEs that were registered only as partial "unmatched same-extent candidate"
  windows (`node115-i3929-hse-*`, `node115-i3929-hse2-*`). Excluded: every other partial window.

What this packet shows
----------------------

Six FDEs, 2,876 bytes, equal the compiled `Debug` formatters of [probe/main.rs](probe/main.rs) outside 81
relocation fields; 2,558 bytes are raw-equal. Each replaces a partial window whose prior candidate differs
outside relocation fields; the prior rows are kept in records.json under `replaces`.

| FDE | Bytes | Function | Prior difference | Fields | Owner (new) |
| --- | ---: | --- | --- | --- | --- |
| 0x294a7e0 | 294 | core `<AddrParseError as Debug>::fmt`, real type | name length 0xa vs 0xe | 11 equal | foundation, rust-core |
| 0x1584de0 | 518 | `<&E as Debug>::fmt`, `E = InvalidIndex(u64) \| InvalidWord(String)` | name lengths 2/3 vs 12/11 | 14 equal | foundation, rust-core |
| 0x241f7d0, 0x241fd30 | 516 each | `<&E as Debug>::fmt`, `E = Static(..) \| Trailing(..)` | tag test and load order | 10 equal, 4 stand-in each | orderbook |
| 0x2d48d20, 0x2d49140 | 516 each | `<&E as Debug>::fmt`, `E = Pct(..) \| Px(..)` | name lengths 5/8 vs 2/3 | 10 equal, 4 stand-in each | assets |

Target observations (re-derived by [verify.py](verify.py)):

- 0x294a7e0 writes `AddrParseError` (14 bytes at 0x601630), then indexes a six-entry length table
  (2, 4, 4, 6, 8, 8) and a pointer table by the `AddrKind` byte: the derived `AddrKind` Debug is inlined. Libcore
  1.95.0 exports only the `Display` impl of this type, so `Debug` is instantiated in the node crate; compiling
  `"..".parse::<SocketAddr>().unwrap()` reproduces it with every field equal (strings, tables, PadAdapter vtable,
  `PadAdapter::write_str`).
- 0x1584de0 selects `InvalidIndex` when the first word is `i64::MIN` (`xor ecx,ecx; cmp rcx,[rax]; jno`), so the
  tag lives in the `String` capacity niche and the `u64` sits at +8. Its callees 0x15eac20 and 0x1500860 equal the
  probe's `<&u64 as Debug>::fmt` and `<&String as Debug>::fmt`. The strings `InvalidIndex`, `InvalidWord` sit
  beside log4rs configuration error names in `.rodata`; the crate is not established.
- 0x241f7d0 and 0x241fd30 test `cmp dword [rax], 2`: `Static` is niche value 2 of a u32 at +0 whose valid range
  is 0..=1, payload at +8; otherwise `Trailing` with payload at +0. Field formatters: 0x241f6f0 and 0x2d47f50,
  respectively 0x241ef70 and 0x2d47e90 in the second copy (registered as orderbook `&TriggerOrder::fmt` and
  action-wire trailing-stop formatters).
- 0x2d48d20 and 0x2d49140 test `cmp dword [rcx], 1` for `Px`, otherwise `Pct`, both payloads at +8; formatters
  0x26a1110 (`&Px` Debug) or 0x26a0db0, and 0x2c7c7e0 (decibps).

Probe and inferences
--------------------

- The derived `Debug` and core's `debug_tuple_field1_finish` are inlined into `<&E as Debug>::fmt`; the field
  formatter stays a direct call to `<&F as Debug>::fmt` with a pointer to the stored reference. The probe gets
  that call shape only when `F::fmt` is large and always inlined, so the stand-ins `n115_<address>` have such a
  body. Stand-in bodies are not compared.
- `Trailing`'s niche is modelled as an `Option<u32>` tag at +0 of a `repr(C)` stand-in; any u32-sized field with
  valid range 0..=1 at +0 gives the same code. `Pct`/`Px` get a u32 tag because their payloads are 8-aligned.
- Owners: 0x241f7d0/0x241fd30 by their orderbook formatter callees, 0x2d48d20/0x2d49140 by the assets `&Px`
  callee. These are derived `Debug` impls of first-party enums, so they carry no library dependency tag; the
  two others keep foundation/rust-core. Real type names of the three enums are not known.
- The second copies call the copies of the field formatters; records.json says "destination is another function
  (window ...)" for those stand-in fields.

Tooling
-------

[tools/](tools) is the tool set of RE-002-node115-rust-core-enum-drops with three changes, needed because the
targets were already covered by partial windows and the formatters' symbols do not name the type:
`packet.json` lists targets with per-window owner and the window each one `replaces`; `--write` matches those
starts even though they are registered, removes the superseded rows and records them; a stand-in callee
referenced through a section symbol is recognised from the relocation detail. `build.sh` adds
`-C symbol-mangling-version=v0` (symbol names only, so stand-in names appear in `<&T as Debug>::fmt`) and keeps
the standard library ThinLTO objects in `OUT/lib` to resolve their data and callees.

Reproduce
---------

    bash research/work-items/RE-002-node115-core-debug-partials/build.sh OUT
    python3 -B research/work-items/RE-002-node115-core-debug-partials/tools/packet.py research/work-items/RE-002-node115-core-debug-partials --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-002-node115-core-debug-partials/verify.py

`--write --objects OUT/objects --lib OUT/lib` regenerated records.json, bodies.bin and the shard. rustc 1.95.0,
ThinLTO, opt-level 3, overflow checks, 1 and 16 codegen units. [offline.log](offline.log) has the raw output.

Next question: the remaining rust-std partial windows 0x29e8e80 (a rayon join-closure drop of two
`DrainProducer`s at +0x18/+0x50, not std mpmc), 0x22f3160 and 0x29aef60.
