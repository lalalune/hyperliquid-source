# RE-012 #3911 | How does a chunk deadline overflow?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1acc23ea7b028de2feed676ced4d8561a8ddfa9b. Independent Rust
in src/node115-owned-frame-send/lib.rs and tests/deadline.rs.
No dependency or lock change.

## Reproduce

From repository root with Python 3, Capstone, GNU readelf and Rust 1.95.0.
Versions and hashes appear in static.log and tests.log. Only Rust tests run.

```sh
p=research/work-items/RE-012-node115-owned-frame-send/deadline-overflow
bash "$p/run.sh" > /tmp/deadline-tests 2>&1
sed "s|$PWD|<repo>|g" /tmp/deadline-tests > "$p/tests.log"
python3 -B "$p/check_deadline.py"
make verify catalogue-check
```

## Evidence

static.log records focused ELF VAs and bytes, three full FDE hashes,
relocations and panic literals. The call at 0x5ab64a0 resolves to
0x15ed960. Start with its Duration result. Clock id 1 goes through
0x5c842e0 to clock_gettime. At 0x5ab64c0 signed overflow XOR the
delay sign selects fallback. Nanoseconds carry at one billion, with
another overflow edge on increment. The extra equality at 0x5ab64f6
is unreachable for two normalized fractions. The fallback callee
0x5cf1ee0 takes another sample, adds 0x38640900 seconds and branches
on overflow to the diagnostic at 0x94a2c1. Both routes acquire context
through 0x64e0848 and store tag 2 at timer +16. Timer-disabled TLS and
clock failures remain outside this projection.

## Results and limitations

Previously the factory only received an ordinal (before.log, base cargo
test --test deadline with the new test). chunk_deadlines supplies an
absolute time to each arm. The test clock models nonnegative signed-range
seconds. The two-chunk sender and second overflow panic pass alongside
seven arithmetic cases per profile. The checker derives expectations from
the decoded flags and immediates. All 14 observations agree. Four branch
inversions rejected, threshold mutation leaves 10/14 and fallback mutation
6/14. Eleven tests per profile, strict Clippy and base make verify and
catalogue-check passed. No target execution, byte comparison, masks or
gate request. Next trace registration from tag 2 on first blocked write.
