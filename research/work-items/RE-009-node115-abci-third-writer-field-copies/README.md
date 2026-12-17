# RE-009 · abci: third Exchange-writer copies of field serializers (21 windows, 1,999 B)

Status: **matches** at relocation qualification for 21 copies (1,999 B), each by reusing the committed build body of an
already registered abci twin. 39 other same-shape copies in the same tree are **not registered** (reasons listed in
compiled.json rejected and in offline.log). Raw log: [offline.log](offline.log).

## Observations (node 115)

- The unregistered 7,009 B Exchange writer copy 0x3c13960 is called only from abci window 0x422ed40. Its two-level direct
  callee tree has 272 functions; per-CGU copies of rmp_serde serialize_field helpers are among them.
- For every registered copy (record.py checks, all required):
  - same FDE size and instruction shape as the twin (branch/call targets and rip displacements masked);
  - same key bytes (first rip-relative lea, length from mov edx imm); the key is the only rip-relative data reference
    in both the copy and the twin;
  - each call destination is a known CGU copy of rmp write_str (0x57cf860, 0x25e8750, 0x41c6110; bound by probe symbol in
    the token_to_approx_usdc_pxs and atomic ptc packets) or is shape-equal to the twin callee at the same position
    (callee_pairs in compiled.json);
  - the twin source body is relocation-qualified against the copy under the twin relocation list;
  - every direct caller path (e8/e9, up to four levels) ends in an abci window, through 0x3c13960 (caller_chain).

## Source

No new source. Each window points at the source bytes of its registered twin (wave1 field serializers or wave3 struct and
prim serializers), which were produced by those packets clean-room builds. The twin id is in each record and window label.

## Not registered (inferences and unknowns)

- 32 copies have a same-key twin whose value callee (often a collect_seq or struct writer copy in another CGU) is not
  shape-equal, so the callee identity is not proven by this check; they may still be the same source.
- 7 copies have no same-shape twin with the same key (for example keys pmr and hil, or helpers without a key literal).
- This packet does not claim anything about 0x3c13960 itself.

## Reproduce

    python3 research/work-items/RE-009-node115-abci-third-writer-field-copies/record.py
    python3 research/work-items/RE-009-node115-abci-third-writer-field-copies/register.py
    python3 -m pytest -q tests/test_abci_third_writer_field_copies_115.py
