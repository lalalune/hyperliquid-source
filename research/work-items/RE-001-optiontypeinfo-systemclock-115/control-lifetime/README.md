# RE-001 #3906 · SystemClock slot writes and reference counts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The earlier model leaked the current-clock reference on ordinary returns,
retained stale unowned objects on reset, and required a matching name
even after a successful custom predicate. [Before](before.log) runs the
expanded tests on PR #11342 at 221eed2d3e. [After](offline.log) uses the
same tests on the corrected projection. Those original negative and positive
results are unchanged.

## Post-merge null-correction follow-up

The follow-up's integration base is
`cbf431b1eddef0bd59adaf325898123795cea160`; later `origin/main` through
`c3576bc3a5b18dbfaf4e0a6be3b0f2046541f7d3` had no scoped changes. The
component includes both the referenced
`f015926efd53509bd054d7d5ca9b8868b7a306be` merge and the overlapping
`94e1306427f7b6bede6876768c0c5d754a1ce25c` option-count correction. The
latter's map-count and empty-detail behavior and tests remain intact. The
already-correct independent adoption retain/release tests were retained,
while three unsupported model behaviors were removed: a destination-slot
`ValueError`, a slot-0x70 null guard, and whole-member null normalization in
the inline record copy.

[Follow-up before](followup-before.log) records the initial 130-check baseline
and the 148-check current-main baseline. [Follow-up offline](followup-offline.log)
records 166 passed, 0 failed after the correction, the authenticated
byte-level static check, and the parent verifier's local toolchain limitation.
The baseline has no valid-path numerical failure: these corrections remove
unsupported behavior outside the valid storage domain. The exact target
instructions below are the evidence for removal; the new valid-path controls
guard against collateral lifetime, ordering, and manager-test regressions.

## Field and branch evidence

- [Invoker](../invoker-5fd4c30.objdump.txt) FDE 0x5fd4c30..0x5fd4cc1.
  The fast path reads the old control at 0x5fd4c91, clears both destination
  words at 0x5fd4c99, and only then tests the old control at 0x5fd4c9c. Only
  the release at 0x5fd4ca1 is conditional. The destination must point to
  storage even when it contains an empty shared pointer. The earlier model's
  `ValueError` for a null slot was an unsupported refusal and is removed; no
  native refusal is inferred. The release callback tests observe both cleared
  words and the not-yet-cleared return Status.
- [Create host](../host-5fd46c0.objdump.txt) FDE 0x5fd46c0..0x5fd4c2e.
  The host saves the current object in r15 and the control in rbp. The use
  increment at 0x5fd4715 or 0x5fd4978 is balanced at 0x5fd48f4 on normal
  return. An empty translation with a null error clears both words at
  0x5fd494b before the release test at 0x5fd4950. Its release callback
  observes the same clear-before-release ordering as the invoker.
- A custom predicate at 0x5fd498e branches directly to translation on false
  and falls through to adoption on true. Only the default path compares names.
  Tests use both an empty and a different name and change the accessor pair
  inside a callback to distinguish the snapshot.
- Adoption stores the object at 0x5fd499c even with identical controls. Equal
  controls branch to 0x5fd49cc. Otherwise 0x5fd49a5 independently tests the
  new control and 0x5fd49be independently tests the old control. The host
  retains a live new control, releases a live old one at 0x5fd49c3, and
  publishes the new control only at 0x5fd49c8. Tests cover old-null/new-live
  and old-live/new-null in addition to identical and distinct live controls.
  With one existing owner of the new clock, the disposal callback sees three
  references and the final count is two. Both atomicity selector branches are
  checked for the same final counts.
- [Default predicate](default-predicate-5d2e770.apple-llvm-objdump.txt)
  FDE 0x5d2e770..0x5d2e832 calls slot 0x70 at 0x5d2e792 and passes the result
  directly to `strlen` at 0x5d2e79f, with no intervening null test. The
  unsupported model guard was removed. The genuine slot-0x90 null test at
  0x5d2e7b9 remains and has a regression control.
- [Copy helper](../copy-5e332c0.objdump.txt) FDE 0x5e332c0..0x5e3354f treats
  each source `std::function` as inline record storage. It reads manager
  fields directly at 0x5e332de, 0x5e3330e, 0x5e3334a, 0x5e33386, and
  0x5e333c5. Only the internal manager is tested, first at 0x5e332ee; the
  other tests are 0x5e3332a, 0x5e33366, 0x5e333a5, and 0x5e333ed. Whole-member
  null normalization was removed, while null-manager and five-valid-member
  controls remain.

## Commands and observed results

The existing audit artifact and a temporary copy in this sparse worktree were
both authenticated as the digest above. The copy and temporary provenance were
removed after verification; the audit checkout was not changed. No target was
executed and no dependency was installed or fetched.

Run at the sparse worktree root with that authenticated copy at
`work/hl-node-115.bin` and its provenance at `provenance/artifacts.json`:

```sh
shasum -a 256 work/hl-node-115.bin
python3 -B tests/test_optiontypeinfo_systemclock_115.py
python3 -B research/work-items/RE-001-optiontypeinfo-systemclock-115/control-lifetime/focused_verify.py
python3 -B research/work-items/RE-001-optiontypeinfo-systemclock-115/verify.py
objdump -d --start-address=0x5d2e770 --stop-address=0x5d2e832 work/hl-node-115.bin
```

Observed with Python 3.12.16 and Apple LLVM objdump 21.0.0:

- Artifact SHA-256 matched the required node #115 digest.
- Model tests: 166 passed, 0 failed.
- Focused static checker: 22 exact instruction sites plus the complete
  slot-0x70 call-to-`strlen` sequence matched; `FOCUSED STATIC CHECKS PASSED`.
- The parent verifier authenticated the artifact and provenance, then stopped
  at `FAIL: excerpt mismatch: builder-5fd0180.objdump.txt`. Its checked-in
  excerpts require GNU objdump 2.42 text formatting, while this host has Apple
  LLVM objdump 21.0.0. This is not reported as a full verifier pass. The prior
  GNU 2.42 `ALL CHECKS PASSED` result remains preserved in `offline.log`.
- `shasum -a 256 -c MANIFEST.sha256` from the parent packet directory reported
  every parent packet file `OK` before this nested follow-up was added.

The model projects ordinary returns with stable storage. It does not establish
concurrent interleavings, callback exceptions, invalid-pointer behavior, or the
internals of the translator and factory. Sparse-tree limits prevented full
repository `make` gates; only the focused model, manifest, disassembly, and
byte-level checks reported here were run. No component gate, full-module
completion claim, raw-identity credit, or binary-equivalence claim changes.
