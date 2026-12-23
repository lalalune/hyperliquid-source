# RE-001-i11390-p03-consensus-header-drop: `drop_in_place::<Header>` at 0x2313280 matches outside relocations

Issue #11390 (rust-core lane p03). Target node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result (from `offline.log`)

One window, `0x2313280..0x231343b`, 443 bytes, 413 raw-equal, newly registered (component consensus). It is a
complete #115 `.eh_frame` FDE; the rebuilt body has the same length and is equal outside the 4-byte relocation
fields. `packet.py --verify` checks every field destination and rejects 411 one-bit changes; a fresh rebuild gives the
same body. Callees: Tc drop `0x230ace0` and Option<Qc> drop `0x2311670` (same length and bytes as the rebuilt ones,
"function equal"), `IntoIter::dying_next` `0x2448aa0` (922 bytes here, 938 in #115: a call target only, not credited
here; it is registered elsewhere) and `sdallocx` through the GOT. 13 rel32 call sites in #115 call the window.

## Observed, inferred, open

Observed: `Vec<[u8; 32]>` at +0 (dealloc size `cap << 5`); at +0x18 an enum whose niche value `0x8000000000000001`
selects a variant with an L1Map of 96-byte rows at +0x20; otherwise `0x230ace0` drops +0x18 and an optional L1Map of
96-byte rows at +0xa8 follows (None = `0x8000000000000001`), dropped inline, with `0x2311670` in the cleanup pad.

Inferred: this is the consensus block `Header` of `RE-001-node115-foundation-header-index` (Vec of transaction digests,
`Parent::Qc(Qc)` or `Parent::Tc { tc, extra: Option<Qc> }`, 13 fixed words), with `Qc.signatures` an
`L1Map<Address, Signature>` (20 + 72 = 96-byte rows). The harness repeats that layout with the Small/Large L1Map
stand-in of the p03 record-drop packets; field and row types are layout equivalents, and the real type names are
not confirmed.

## Build

Rust 1.95.0, `opt-level = 3`, `lto = "thin"`, `overflow-checks = true`, tikv-jemallocator 0.6.0 (vendored paths),
`-Csave-temps`, `codegen-units = 2`, and `rows_sig` (a second B-tree user that keeps `dying_next` out of line). Both are
build devices, not claims about the node build. Control in `offline.log`: codegen-units 4 gives a 459-byte body.

Relocation fields are decoded from #115 and their destinations checked against the names in the object; they are
not predicted by a link.

```
sh research/work-items/RE-001-i11390-p03-consensus-header-drop/rebuild.sh NEW_TARGET_DIR
python3 tools/run_tests.py --only tests/test_i11390_p03_consensus_header_drop_115.py
```
