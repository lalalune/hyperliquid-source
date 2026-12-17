# RE-011 #3918 paired level failure order for 0x0808

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 79fd7abc14ed4d3bdca6e76991486ababac0c1ea.
Independent change in src/evm/src/precompiles.rs.

## Reproduce

At this packet commit from repository root with the logged versions,
locked offline dependencies and Python Capstone for the sibling probes

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-member-order
bash "$q/replay.sh" >work/order.log && diff -u "$q/offline.log" work/order.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log copy the packet into the same path at the reference
and capture stdout of bash "$q/check.sh" until the debug assertion.
Only compiled reconstruction and synthetic inputs execute.

## Evidence

Change types: non-ui
Test results: 38 EVM tests and 15360 sibling index comparisons per debug and release profile plus 512 focused comparisons per profile.
Proof of change: before.log shows 136 failures. offline.log shows zero after ordering the member conversions and deferring stored conversion.
Runtime logs: offline.log includes source and lock hashes, raw ELF VA excerpts, enclosing FDEs, three relative slots and test outputs. Baseline catalogue-check failed on shared README.md.

## Observations

0x3c4aa61 supplies a present requested index. Both calls at 0x3c4ab2c
and 0x3c4ab46 precede the first error test. Count other than one
returns error zero at 0x469f4d8. For a different book index each live
side reaches 0x3c06980 through slot 0x64e4ee8. The second call at
0x469f789 still runs after the first zero result. The conditional move
at 0x469f7e5 favors the first failure. The spot bound at 0x3c06995
precedes price arithmetic. At 0x3c1175a an error skips the stored stage.
Even on success 0x3c05b2b and 0x3c05b30 require at least one matching
index before 0x46deb90 converts the other stored qword unconditionally.

## Interpretation and limits

oracle.rs keeps both books readable but limits spots to one. A conversion
of book one therefore reaches the bounds edge, modeled as unavailable.
Cases zero and one put the non-singleton first and last. Case two maps
both memberships to book one. These three use local median 50 only with
two empty peer sides. Case three retains membership and reaches the
bounds edge even with empty sides. The matrix varies both signed levels
and stored value over four choices each through decoded and context paths.
These inconsistent rows are access controls. Native panic and runtime
results remain untested. The outer callback collapses native errors to
fallback. No compiled identity, masks, registration or gate requested.
Next separate the peer level reads from the later stored qword load.
