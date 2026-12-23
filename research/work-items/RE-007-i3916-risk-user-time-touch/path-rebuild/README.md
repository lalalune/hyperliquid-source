# RE-007 #3916 #17906 · Rebuild at 0x447ebf0 across checkouts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Evidence

Change types: non-ui
Proof of change: A clean locked rebuild passed the byte comparison but failed records.json drift. The old check handled only the outer function symbol. Six local call labels also change when the same Cargo workspace and its three path dependencies move.
Test results: Two builds at each of three locations reproduced the same 500-byte object body. All 468 bytes outside the eight relocation fields match #115. Nine additional rejection cases and the original three byte controls passed.
Runtime logs: [offline.log](offline.log) and the unmodified [symbol strings](symbols.tsv) for the archived record and each checkout.

The first six relocation fields reference four legacy Rust names. Their
16-digit lowercase Rust disambiguators vary. Three names also have a
decimal LLVM suffix. Require the complete mangled path, presence or
absence of each suffix and all call offsets. Calls at offsets 151, 407
and 471 must still name a single identical symbol. The unwind and panic
symbols at 490 and 496 stay exact. This comparison is applied to a copy
only after both builds in the same tree agree without normalization.
The raw object, relocation widths, kinds, addends, call targets, source
digests and compiler identity are unchanged. No new byte mask applies.

The archived bodies and records are untouched. This does not establish
linked identity. In particular the comparison still leaves 32 bytes of
relocations unresolved.

Reproduce with the pinned compiler and dependencies from the repository root.

```bash
python3 -B -m unittest discover -s tests -p test_risk_user_time_touch_115.py -v
p=research/work-items/RE-007-i3916-risk-user-time-touch
python3 -B "$p/verify.py" --rebuild
```

To repeat the path experiment, copy the six source files listed in
`verify.py` and the sibling `src/node115-risk-spot-hold-release/vendor`
directory under two new roots, retaining their relative paths. Make
the authenticated artifact available at the same relative path in
each. Point the imported verifier's ROOT at each location, call
`measure()` and pass both returned values to `check_rebuilt`. The
literal suffixes in the TSV are specific to the four input locations.
