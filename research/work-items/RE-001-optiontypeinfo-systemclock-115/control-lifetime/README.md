# RE-001 #3906 · SystemClock slot writes and reference counts

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The earlier model leaked the current-clock reference on ordinary returns,
retained stale unowned objects on reset, and required a matching name
even after a successful custom predicate. [Before](before.log) runs the
expanded tests on PR #11342 at 221eed2d3e. [After](offline.log) uses the
same tests on the corrected projection.

## Field and branch evidence

- [Invoker](../invoker-5fd4c30.objdump.txt) FDE 0x5fd4c30..0x5fd4cc1.
  The fast path reads the old control at 0x5fd4c91 and clears both
  destination words at 0x5fd4c99. Only the release at 0x5fd4ca1 is
  conditional. The destination must point to storage even when it
  contains an empty shared pointer. ValueError models a missing slot
  outside the supported input domain. No native refusal is inferred.
- [Create host](../host-5fd46c0.objdump.txt) FDE 0x5fd46c0..0x5fd4c2e.
  The host saves the current object in r15 and the control in rbp.
  The use increment at 0x5fd4715 or 0x5fd4978 is balanced at 0x5fd48f4
  on normal return. An empty translation with a null error clears
  both words at 0x5fd494b before the release test at 0x5fd4950.
- A custom predicate at 0x5fd498e branches directly to translation on
  false and falls through to adoption on true. Only the default path
  compares names. Tests use both an empty and a different name and
  change the accessor pair inside a callback to distinguish the snapshot.
- Adoption stores the object at 0x5fd499c even with identical controls.
  Equal controls branch to 0x5fd49cc. Otherwise the host retains a live
  new control, releases a live old one at 0x5fd49c3 and publishes the
  new control at 0x5fd49c8. With one existing owner of the new clock,
  the disposal callback sees three references and the final count is two.
  Both atomicity selector branches are checked for the same final counts.

Run at the repository root.

```sh
python3 -B tests/test_optiontypeinfo_systemclock_115.py
python3 -B research/work-items/RE-001-optiontypeinfo-systemclock-115/verify.py
```

The parent verifier authenticates the ELF and replays the excerpts,
FDEs, callers and tests. The model projects ordinary returns with stable
storage. It does not establish concurrent interleavings, callback
exceptions or the internals of the translator and factory. No component
or raw-identity credit changes.
