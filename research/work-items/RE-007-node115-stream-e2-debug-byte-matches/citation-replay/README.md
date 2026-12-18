# RE-007 #3916 · Stream E2 ownership and unwind citations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline base 16eb5765199a1e4c7f97a99821a86bae94d08f4d. No captured execution.

The original replay failed on Float. Checking only that overlap exposed
two vaults ledger citations. An exhaustive records.json scan found eleven
exact intersections including four previously authenticated rate bodies.
No partial intersection qualifies. See [verification.log](verification.log)
for failures and the regression run.

* At 0x44db400..0x44db528 the outer Float formatter has a 296-byte body
  and FDE 0xec27b0. The independent Float probe and Stream E2 object agree
  byte for byte. All eight relocation fields agree with Wave 5 row 98.
  The placed registration resolves five fields, improving raw agreement
  from 266 to 286 bytes. Its remaining fields stay unresolved. The scalar
  dispatch at 0x46dc810 is outside Stream E2.
* High rate unwind rows 0..3 cite the same four registered compiler
  bodies already verified by the rate code replay. Linked bytes may differ
  from the objects only inside their original relocation fields.
* Vaults census rows 41 and 47 cite their existing Wave 5 IDs in the
  historical registry snapshot. At 0x44dbab0 and 0x44e5c60 both original
  compiler bodies match the live probe. Each remains bound through both
  later placements. These are exact-registration rows with zero new credit.

The verifier authenticates the complete three historical reports by their
manifest digests and checks only the specified path, row and address.
Source and comparison files for the placements and compiler originals
must match current registry pins. All other overlaps remain subject to
the original refusals. Tests mutate compiler bytes, field sets, row numbers,
paths, report bytes and target, extent, owner, target digest, relocation
pointers, evidence pins and prior-candidate links.

[Float replay](replay.log) and [other six sites](replay-others.log)
retain static frame checks, source hashes and linked probe comparisons.
Rust 1.95.0 with the peer packets' recorded ThinLTO commands produced
their identical complete ELFs, unwind rows and immediate code witnesses.
Float rejected 16 unwind and 28 code mutations. Rates rejected 32 unwind
mutations. These comparisons use the peer build functions directly.
The historical Float input hash for tools/byte_progress.py differs from
the current file, recorded in the log. The archived report remains
unchanged. No claim of whole input-manifest replay or downstream helper
equivalence. No change to registry entries, byte credit or gates.

From the repository root:

    p=research/work-items/RE-007-node115-stream-e2-debug-byte-matches
    python3 -B "$p/verify.py" --self-test
    python3 -B -m unittest -v tests/test_stream_e2_debug_byte_matches_115.py
    (cd "$p/citation-replay" && sha256sum -c MANIFEST.sha256)
