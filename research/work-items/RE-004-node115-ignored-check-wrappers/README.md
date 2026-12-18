# RE-004 #3908: ignored-result check wrappers of node #115

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

This packet registers 2 previously uncompared #115 functions under assets (2 x 150 B = 300 B; 286 B raw-equal, the
other 14 B are the two call displacements of each body, masked as PLT32 relocations and not linked by us):
0x54e11c0 and 0x54e1260. Each equals in length and in every byte outside the call fields a function compiled from
src/lib.rs (rustc 1.95.0, release, ThinLTO, codegen-units 16, overflow checks, jemalloc, crates through [patch]).

## Observations
- Both bodies: if the second argument (the tag of an Option<u64> passed as two registers) is 1, call a check
  (0x54e03e0 resp. 0x54df920, 2,776 B / 2,739 B, not rebuilt here) as check(a, v, d, false, e) with a 112-byte
  Result<(), Error> return slot; if its u16 tag is not 0x1a2, copy the error with aligned 16-byte moves to a second
  slot and call 0x5630000, an exact copy of the shared Error drop 0x42320d0 (RE-001-i3925-vaults-error-drop).
- src/tags.rs is that packet's 418-variant Error (Ok niche 0x1a2), with one change: variant E2 holds a payload of
  type W = u128, because #115 loads the error with movaps. Control (offline.log): the 8-aligned Error (feature align8)
  differs at the movups/movaps opcodes.
- Control (offline.log): `let _ = check(..)`, `.ok()` and `.err()` give other bodies; only
  `if let Err(err) = check(..) { drop(err) }` gives the 150-byte body.
- 0x2a83e50 (150 B) has the same bytes outside the call fields but calls 0x2a82ea0 and a 488-byte drop at
  0x2aae850, not the Error drop above, so its error type is not shown to be this one. It is not registered here.

## Inferences
- The checks take &State, a u64, a reference, a bool and a u64; their names, State and the stand-in bodies are ours.
  Only the wrappers are claimed. Ownership (assets) follows owners.tsv (inventory lead; labels near 0x54e0ec0 name
  address totals of the qtys module). The owning type of the Error variant with the 16-byte alignment is unknown.

## Reproduce
    CARGO_TARGET_DIR=OBJ CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline
    python3 wrappers.py --verify --rebuild OBJ/release/libnode115_ignored_check.a
    python3 tools/run_tests.py --only tests/test_assets_ignored_check_wrappers_115.py
