# RE-007 #3916: node #115 FundingTracker constructor 0x44d9510 (relocation-qualified)

- Component: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: complete `.eh_frame` FDE `0x44d9510..0x44d98c9` (953 B), newly registered.
- Source: `src/node115-risk-funding-tracker-new` (MIT, forbids unsafe code), rustc 1.95.0, opt-level 3,
  overflow checks, 16 codegen units, ThinLTO, `CARGO_INCREMENTAL=0`, indexmap 2.10.0 / hashbrown 0.15.4 vendor copies.
- Result (offline.log): 879/953 raw equal; 870/870 bytes equal outside 20 relocation fields and one 3-byte
  `gottpoff-ie-le` TLS rewrite. Every relocation destination is checked against #115. No gate changes.

## Observations (binary)

- Reached only through GOT slot `0x64eaaa8` from the indirect call at `0x446a6e4` in `0x4469de0..0x446a859`
  (the perp DEX registration path that also builds the new clearinghouse; it copies the 0x170-byte result to its frame).
- The body writes a 0x170-byte value: four insertion-ordered maps (empty hashbrown table from the 32-byte constant at
  `0x64887a0`, whose ctrl pointer is RELATIVE to the 16 x 0xff group at `0x450150`, and a std `RandomState` taken from
  the `KEYS` thread-local at tp-0x450, with `get_or_init_slow` `0x3f11000` on first use), an empty small-map
  (words 0, 8, 0, 0) at +0x120, the f64 0.0003 at +0x140, the u64 6_000_000_000 at +0x148, an empty B-tree at +0x150
  and false at +0x168.
- Store order and the cleanup pads give the construction order: small-map, map 1, f64, u64, B-tree, bool, maps 2-4.
- #115 keeps the serde names of `struct FundingTracker with 9 elements` in this order: asset_to_premiums,
  override_impact_usd, default_clamp, default_impact_usd, hl_only_perps, use_binance_formula,
  perp_to_funding_multiplier, perp_to_funding_interest_rate, perp_to_funding_clamp (string run at file
  offset 0x5c9121 and four other copies). Nine fields, matching kinds and the same order.

## Inference

- The function is the FundingTracker constructor: field kinds, count and order agree with the serde names, and the
  field types follow the RE-001 state harnesses (trackers.rs: `L1Map<Perp, Vec<f64>>`, `SeqMap<Perp, Ntl>`, f64,
  Ntl, `BTreeSet<Perp>`, bool, three `SeqMap<Perp, f64>`). The name `new`, the newtypes Perp and Ntl and the
  meaning of the two constants (default clamp 0.0003, default impact 6e9 raw units) are inferences.
- Declaring the fields in serde order reproduces both the store order and the #115 layout (the rustc niche sort puts the
  four maps first). Declaring them in layout order gives the same size with a different store order (307 bytes differ,
  scratch probe, not committed).
- The three cleanup drops of maps 1-3 call one body in #115 (`0x44dec40`) and in this build (rustc merges the identical
  drop glue of the f64 maps into the `SeqMap<Perp, Ntl>` drop).

## The TLS field

The object loads the KEYS address with a GOTTPOFF load, `mov r15, [rip + disp]` (bytes 4c 8b 3d); #115 has the local-exec
form `mov r15, imm32` (bytes 49 c7 c7, imm -0x450). This is the x86-64 psABI IE-to-LE relaxation a linker applies to an
executable; verify.py accepts exactly that rewrite through `tools/byte_progress.relaxation_bytes` and also checks that
the linked build of this crate carries 49 c7 c7 at the same place (offline.log). The record names it with
`"relaxation": "gottpoff-ie-le"`.

## Reproduce

    python3 research/work-items/RE-007-i3916-funding-tracker-new/verify.py      (builds twice, compares, runs 9 controls)
    python3 tools/run_tests.py --only tests/test_funding_tracker_new_115.py       (no build)

Not claimed: a linked #115 image, the unwind record (covered by the bulk unwind comparison), or any gate.
