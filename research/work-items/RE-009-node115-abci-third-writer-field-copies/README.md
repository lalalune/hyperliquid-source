# RE-009 · abci: third Exchange-writer copies of field serializers (29 windows, 4,419 B)

Status: **matches** at relocation qualification for 29 copies (4,419 B), each by reusing the committed build body of an
already registered abci twin. 69 other same-shape copies in the same trees are **not registered** (reasons listed in
compiled.json rejected and in offline.log). Raw log: [offline.log](offline.log).

## Observations (node 115)

- The unregistered 7,009 B Exchange writer copy 0x3c13960 is called only from abci window 0x422ed40. The two-level direct
  callee trees of 0x3c13960 and of the abci writers 0x422ed40, 0x5480950 and 0x5481900 have 473 functions; per-CGU
  copies of rmp_serde serialize_field helpers are among them. 27 registered copies sit under 0x3c13960 or 0x422ed40;
  0x56761a0 (user_to_display_name) sits under 0x5480950/0x5481900.
- For every registered copy (record.py checks, all required):
  - same FDE size and instruction shape as the twin (branch/call targets and rip displacements masked);
  - same key bytes (first rip-relative lea, length from mov edx imm); the key is the only rip-relative data reference
    in both the copy and the twin;
  - each call destination is a known CGU copy of rmp write_str (0x57cf860, 0x25e8750, 0x41c6110; bound by probe symbol in
    the token_to_approx_usdc_pxs and atomic ptc packets) or is shape-equal to the twin callee at the same position
    (callee_pairs in compiled.json), or passes tier 2: equal after collapsing nop encodings and the operand size of
    cmp against memory (observed difference: cmp dword vs cmp qword on the L1Map iterator tag), with the same multiset
    of exact shapes among its own direct callees;
  - the twin build source body is relocation-qualified against the copy under that build relocation list. Since
    2f18821a6e many twin windows point at relocations-wave2 placed.bin bodies (policy hold); record.py walks the
    prior_candidate chain to the first non-placed build source and never uses a placed.bin body;
  - every direct caller path (e8/e9, up to four levels) ends in an abci window, (caller_chain).

## Source

No new source. Each window points at the build bytes of its registered twin (wave1 field serializers, wave2 L1Map
serializers, wave3 struct and prim serializers, wave8 rmp-serde serializers), produced by those packets clean-room builds. The twin id is in each record and window label.

## Not registered (inferences and unknowns)

- Tier 2 is weaker than exact shape equality. tier2_cross_check in compiled.json lists, for each tier-2 callee, the
  other registered L1Map twin value callees that also pass tier 2: the 1,131 B callees of validator_to_staged_rewards
  (0x4142870) and user_to_evm_to_l1_wei_remaining (0x418bc00) each also pass against the other twin callee, so for those
  two the callee binding does not separate the two row types; the key bytes and the caller chain still bind the field.
- 4 of the 29 copies use tier 2 (keys token_to_first_time_enabled_as_quote, validator_to_staged_rewards,
  user_to_evm_to_l1_wei_remaining, token_fees_collected).
- Most other copies have a same-key twin whose value callee (often a collect_seq or struct writer copy in another CGU) is not
  shape-equal, so the callee identity is not proven by this check; they may still be the same source.
- Some copies have no same-shape twin with the same key (for example keys pmr and hil, or helpers without a key literal).
- This packet does not claim anything about 0x3c13960 itself.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-third-writer-field-copies/record.py
    python3 research/work-items/RE-009-node115-abci-third-writer-field-copies/register.py
    python3 -m pytest -q tests/test_abci_third_writer_field_copies_115.py
