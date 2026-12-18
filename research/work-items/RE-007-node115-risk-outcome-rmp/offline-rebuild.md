# RE-007 #3916 and #11389 · Offline OutcomeSpec and OutcomeEntry replay

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The original build description and negative results remain in the packet.
The reconstruction uses Rust 1.95.0. No captured executable was run.

At `e10c6b58c6dd2e6afb0a58b97f3aef6fe1d9c407` the ten serializer
comparisons could not be rebuilt in an empty Cargo home. The lock required
seven registry archives, beginning with the primitive-types dependency.
The first-party lock tests also detected this independently.

[The archive hashes](crates.sha256) come from that lock. Six complete
crates.io archives are unpacked under `src/node115-risk-outcome-rmp/vendor`.
Their original licenses, headers and manifests are preserved. The existing
precompile vendor tree supplies crunchy 0.2.4. All eight upstream files in
that copy match, excluding the upstream .gitignore. Its Cargo checksum
metadata also identifies the same archive. The 27 package names, versions
and dependency edges are unchanged. Only Cargo's source locations changed.

The independent comparison checks the ten complete FDEs against the
committed object bodies and relocations. The original build metadata in
records.json describes the original registry build. No ownership, body,
compiler flag, relocation, or gate changed. The address model and negative
controls in the original README still apply.

Run from the repository root with the pinned toolchain installed.

```sh
export CARGO_HOME="$(mktemp -d)" CARGO_NET_OFFLINE=true
p=research/work-items/RE-007-node115-risk-outcome-rmp
python3 -B "$p/verify.py" --rebuild --report
python3 -B "$p/negatives.py"
python3 -B tools/run_tests.py --only test_risk_outcome_rmp_115.py test_first_party_locks_resolve_115.py test_restored_offline_locks_115.py
```
