# RE-007 #3916 · Vacant oracle cap inserts in a wrapped ring

Risk, Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2fbe341173b161355d9992ac3e058aefd1ae8ff1. The sibling cap-stage
assumed ordered rows beyond the structural call. This follows both inserts
through return and compares the dependency emitted by the risk crate.

## Reproduce

From root on Linux x86-64 with the crate lockfile and versions in offline.txt

    d=research/work-items/RE-007-node115-risk-oracle-scaled-value/cap-ring-moves
    python3 "$d/replay.py" >work/ring-check
    cmp "$d/offline.txt" work/ring-check
    cargo test --offline --locked --manifest-path src/node115-risk-oracle-scaled-value/Cargo.toml --target-dir work/i3916/test-ring
    python3 -m unittest tests.test_risk_oracle_scaled_value_115
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: One Rust and five Python tests passed. Two offline release
archives and their probe results agreed. Replay reproduced byte for byte.

Proof of change: At ELF VAs 0x2dbefa0 and 0x4dd3d10 the calls at +0x189
search and +0x272 insert. The latter reaches 0x24b9d30 or 0x57eccc0.
When distances tie, JAE selects front movement. With ten rows at head
69 and insertion index five, three overlapping-safe moves produce head
68. Changing JAE to JA leaves logical contents identical but head 69.
Both paths return EAX=2 for a new key. The probe checks the Rust outer None.

Runtime logs: [offline.txt](offline.txt) gives FDE bounds and hashes,
caller xrefs, insert helper and wrap_copy instructions, then path, length,
head, rank, tag, (destination, source, bytes) relative to storage, and
static model and Rust result hashes. Results include head, length and
ordered key/value pairs. Zero denotes absent for these nonzero fixtures.
Only independent Rust executes natively. Static x86_115 uses synthetic
memory and snapshot copies at the ELF memmove import.

## Implementation and comparison

The MIT probe calls stage_cap from src/node115-risk-oracle-scaled-value.
240/240 cases agreed including clears, endpoints and wrapped rows up to
length 63. Full release wrap_copy section versus FDEs at 0x24dd3f0 and
0x5816130 gave 698/725 raw each, 725/725 each after applying nine actual
GOTPCREL relocations to memmove@GLIBC_2.2.5 slot 0x64df568. No masks.
The adjacent slot fails both. Source hex and relocation records are logged.

## Results and limitations

Already registered rust-alloc windows in dep-rust-alloc-02.json. No new
credit or gate. No allocation, unwind, libc body, caller identity or full
ELF proof. Next trace vacant tree inserts into leaves with spare capacity.
