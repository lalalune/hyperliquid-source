# RE-011 #3918 How does a paired spot price convert?

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 72d3b52770db88e5325b3d2ab248cec9b7915f00.

## Reproduce

From repository root at this commit with the unchanged src/evm/Cargo.lock
and versions in offline.log, offline only

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-complement
bash "$q/replay.sh" >/tmp/complement.log && diff -u "$q/offline.log" /tmp/complement.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: 19 tests and 648/648 synthetic result pairs per debug and release build.
Proof of change: src/evm/src/precompiles.rs now implements SpotReadState::complement_price where only local fallback pricing existed. src/evm/tests/spot_pair.rs tests error precedence and invalid index rejection.
Runtime logs: offline.log includes ELF FDEs, relocation, raw instructions, fixture digest and comparisons. No captured program executed.

Both first levels (0x469f757, 0x469f789) and stored prices
(0x46debf0, 0x46dec48) call slot 0x64e4ee8. The complete FDE
0x3c06980..0x3c06b46 reads a token from a 32-byte spot record.
The two lookups use 24-byte and 160-byte entries with singleton
comparisons or calls to 0x47172c0 and 0x3ed2180/0x3ed2280.
Misses store 3 or 4. At 0x3c06a96 the first member differing from
that token wins, including an inconsistent reverse mapping. Two equal
matches produce 1. The selected token needs exactly one spot (+0x60
at stride 344) or returns 0 as error byte. Above 100000000 returns
8, equality 9. Success writes the index and unsigned difference.
Only the low byte of the first word is defined on error, with zero
second word. Semantic names are inferred.

## Limits

vectors.py reads .text at VA minus 4096 and checks member offsets,
branch conditions and target constants for nine member combinations,
nine list cardinality combinations and eight price boundaries.
None on bounds failure is adapter policy. Native panics, hash probing,
compiled identity and masks are outside this comparison. No registration
or gate requested. Next join both callers to 0x3c11570.
