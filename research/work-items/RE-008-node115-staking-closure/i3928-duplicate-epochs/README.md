# RE-008 #3928 — duplicate validator epoch selection

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and interpreter revision 7b1575460db65981f2b7b7b0c2d31c869e8ca31c.
Independent MIT Rust in src/node115-validator-epoch-ring/src/lib.rs.
This corrects the value model using the pivot finding of
RE-001-node115-wrapped-key56-search. The original snapshot cases used
distinct keys. Sorted duplicates are legal inputs to this Rust API.
Their production reachability remains unknown.

## Evidence

Original ELF VAs, half-open. The direct call at 0x36c84ed inside
[0x36c8430,0x36c8776) tests AL and bounds RDX before converting that
logical index to a physical 56-byte row. The full callee FDE
[0x4551810,0x455192b) has no calls. Both unsigned CMOVA instructions
retain the higher probe on equality. The wrapped pivot equality at
0x4551852 returns immediately with capacity minus head in RDX.
For sorted input, an upper bound minus one on a hit therefore suffices
after handling that pivot. Bounds and order validation remain host-only.

## Reproduce

From root with the locked crate, Python, Capstone and rustc versions
in offline.log. Only independent Rust runs natively. The repository's
static instruction interpreter reads digest-checked bytes with synthetic
memory. No node process, real fixtures or external calls.

```sh
d=research/work-items/RE-008-node115-staking-closure/i3928-duplicate-epochs
python3 "$d/replay.py" | diff -u "$d/offline.log" -
cargo test --offline --locked --manifest-path src/node115-validator-epoch-ring/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml
```

Both cargo suites passed. The log retains the caller slice and full search,
input source hashes and first disagreements (head, live, needle, physical
keys then expected and observed flag/index). All sorted lists of length
0–5 over 0, 2^63 and u64::MAX, every head, zero/one spare and six probes
give 518/2862 disagreements before and 0/2862 after. Both in-memory
CMOVAE mutants diverged. These are semantic comparisons only. No masks,
ABI, rebuild identity or new registration (already foundation-map-search-4551810).
No gate requested. Next trace whether writers enforce unique epoch keys.
