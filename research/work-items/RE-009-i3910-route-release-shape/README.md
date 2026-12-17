RE-009 (#3910): Route release drops, relocation-qualified match (3 FDEs, 459 B)
==============================================================================

Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Toolchain: rustc 1.95.0 (59807616e 2026-04-14). Static analysis only.

Result
------

The three 153 B storage residual FDEs 0x5b0a510, 0x5b0d4b0 and 0x5b27940
(all called from the landing pads of 0x5b57a00) are reproduced by
`drop_in_place::<Route<4>>` (0x5b0a510) and `drop_in_place::<Route<8>>`
(0x5b0d4b0, and its twin 0x5b27940) from `harness/`. For each target,
`match.py` shows (see `offline.log`):

- the rebuilt body is 153 B, equal to the target outside the 32 bytes of its
  8 relocation fields (`unmasked equal True`); 127, 127 and 125 bytes are raw
  equal before placement;
- each relocation destination is resolved without reading the target
  window: direct calls by registered window (writer drop 0x5b1f1c0, tree drop
  0x5246b60 or 0x524a160), GOT slots through `.rela.dyn` RELATIVE entries to
  registered windows (`_rjem_sdallocx`, `Arc::drop_slow` = 0x1697b60,
  `panic_in_cleanup`), `_Unwind_Resume` through `.rela.plt` and its stub;
  with those destinations placed, the body equals the target bytes;
- the FDE extent of each target is exactly the window;
- a fresh build (`compare.py --build` into an empty target dir) gives the same
  object bytes and relocations (`match.py --object`).

0x5b27940 reuses the Route<8> body: its eight relocation destinations equal
those of 0x5b0d4b0 (checked in `match.json` and the test).

What changed against the earlier partial state
-----------------------------------------------

The earlier revision of this packet (157 B, three differing sites; first part
of `offline.log`) used `writer: Option<DailyLiner>` and a single bin crate.
Two source facts close all three sites (`controls.py`, logged):

1. Writer None test (`cmp [rbx+0x48], 0; js`, both paths) and landing-pad
   block order: the writer field is an enum with two dataless variants and the
   DailyLiner variant *between* them, here
   `enum Writer { Disabled, Daily(DailyLiner), Pending }`. rustc 1.95
   `codegen_get_discr` (rustc_codegen_ssa/src/mir/operand.rs) emits
   `icmp eq tag, niche_start` for one tagged variant (`Option`: `je MIN`,
   158 B). With several niche variants and a tag range that does not wrap it
   emits `tag >=u niche_start`, and only when the untagged variant lies inside
   the niche variant range does it add the `assume(tag != MIN+1)` that lets
   LLVM reduce the drop test to the sign test. Data variant last gives
   `jl MIN+2` (158 B).
2. `Arc::drop_slow` GOT call: the Route code lives in the package's lib target
   (`harness/src/lib.rs`), called from the bin. With all code in the bin crate
   the call is a direct `call rel32` (152 B).

Which Route<N> for which FDE: `treemap.py` compares each model tree drop
(callee of Route<N>'s drop) with the two target tree drops. Route<4>'s is
within 14 bytes of 0x5246b60 and Route<8>'s within 14 bytes of 0x524a160 (102
or more bytes for every other pairing). Both target tree drops are registered
by other packets; this packet claims only the three route drops.

Inference and limits
--------------------

- Observation: the router at 0x57c58d0 stores `isize::MIN` at Route+0x48
  (`compare.py --static`), the first niche value, i.e. the first dataless
  variant (`Disabled` here). The names `Writer`, `Disabled`, `Pending` are
  invented; the binary fixes only the layout: a dataless variant before the
  DailyLiner variant and at least one after it.
- The key and value types of the optional tree are layout representatives
  (`[u32; 4]` keys, `[u32; N]` values), not recovered names.
- The writer drop 0x5b1f1c0 is not rebuilt here (the harness DailyLiner drop
  is 419 B against 360 B); the route drops only call it.

Reproduce
---------

```sh
python3 research/work-items/RE-009-i3910-route-release-shape/match.py --verify
python3 research/work-items/RE-009-i3910-route-release-shape/compare.py --build "$PWD/work/route-shape"
python3 research/work-items/RE-009-i3910-route-release-shape/match.py --object "$PWD/work/route-shape/release/deps"
python3 research/work-items/RE-009-i3910-route-release-shape/treemap.py "$PWD/work/route-shape/release/deps"
python3 research/work-items/RE-009-i3910-route-release-shape/controls.py "$PWD/work/route-controls"
```

The build needs the vendored crates of `src/node115-base` and the cargo cache
pinned by `harness/Cargo.lock` (offline, locked). Windows:
`node115-fp-storage-route-release-5b0a510`, `-5b0d4b0`, `-5b27940` in
`research/byte-windows/fp-storage.json`. Code here is MIT.

Change types: non-ui
