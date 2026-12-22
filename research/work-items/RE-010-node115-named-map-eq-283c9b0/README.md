RE-010 #3924: derived PartialEq for a {String, L1Map} struct at 0x283c9b0 (74 B, relocation-qualified)

Result: the complete #115 FDE 0x283c9b0..0x283c9fa equals the rustc 1.95.0 object body of
<Named as PartialEq>::eq in main.rs outside two declared relocation fields. All 66
non-relocation bytes are equal, and the two fields cover 8 bytes (records.json counts 67 equal
bytes because one displacement byte coincides; offline.log). The relocation destinations are
decoded from the target and checked for kind, never written into the committed body
(rebuilt-a.hex is the unplaced object body).

Observations (from the node bytes, see offline.log):
- The body compares the String length (+0x10), then calls bcmp through the GOT slot 0x64df9f8
  (GLOB_DAT bcmp) on the two pointers (+0x8), and tail-jumps to 0x2e3b250 with both arguments
  advanced by 0x18.
- 0x2e3b250 is the start of a registered foundation window (L1Map with 48-byte entries,
  PartialEq::eq, from RE-001-i3914-l1-map-eq-and-cmp-wave2).
- The only reference to 0x283c9b0 is the tail jump at 0x293a43a (refs.py scans .text for rel32
  call/jmp/jcc and rip-relative lea, and .rela.dyn for addends). It sits inside the
  1,117 B enum PartialEq at 0x293a3a0, which compares a u64 at +0x40 of one variant and then
  jumps here with both pointers advanced by 8.

Inferences (model, not proven names):
- The struct is #[derive(PartialEq)] over (String, L1Map<K, V>) in that declaration order, with
  48-byte L1Map entries. Named, the key/value types (u64, [u64; 5]) and the field names are
  placeholders that give the same layout. The L1Map definition and its out-of-line eq are copied
  from the foundation packet (its eq is #[inline(never)] there as well).
- Owner (2026-12-22): action-wire. The body is byte-identical, destinations included, to 0x262f480, the
  registered action-wire `<OutcomeDeployAction as PartialEq>::eq` (RE-010-i3912-action-traits-clone-debug), and its
  only caller is the action enum PartialEq 0x293a3a0 (owner table: action-wire lead). The earlier attribution to
  action-dispatch came from the FDE-neighbour inference of the residual ledger. The window id keeps its old name. The bcmp and L1Map eq callees are not credited here.

Negative control: declaring the map before the name changes the comparison order and fails at
the first relocation field (verify.py --negative).

Unknowns: what the enum at 0x293a3a0 is and which variant holds this struct. The enum
PartialEq itself is not compared here.

Reproduce: python3 research/work-items/RE-010-node115-named-map-eq-283c9b0/verify.py (needs
rustc +1.95.0 with the x86_64-unknown-linux-gnu target, capstone and the #115 node artifact).
--write regenerates records.json and rebuilt-a.hex. Test:
tests/test_action_dispatch_named_map_eq_115.py.
