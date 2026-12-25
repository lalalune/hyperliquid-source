# RE-004 #3913 | Spot user volume fields in the copied-byte visitor

Component fees, Linux x86-64 node #115, ELF virtual addresses.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout 513fcd7516 on 176dfdc5d1. This closes one selected
comparison in the M list of RE-004-node115-fees-function-inventory. The two
fee type names explain the attribution. The surrounding record looks like
spot user state. Count only the serde_core specialization as a vendored
window allocated to fees. No first-party, helper, twin or gate credit.

## Reproduce

Run at the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
GNU nm, Python, pyelftools and Capstone. The inputs are the existing locked
RE-004-node115-token-info-writers/harness dependencies, state.rs and the
ELF. The map and volume model follows the MIT Rust in
RE-004-node115-fee-state-visitors/harness/l/src/{lib,book}.rs. The probe
models the fields exercised here, including the 32-byte balance row.
No assumption that all other formats or quantity decoders are equivalent.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-byte-state
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

build.sh pins two offline release builds with overflow checks, 16 CGUs,
ThinLTO, inline threshold 250, cold threshold 120 and unswitch threshold
150. The serde_core source prefix is remapped to the observed diagnostic
path during dependency compilation. Only independently compiled tests run.
Objects and compiler logs go under work/fees-byte-state. To regenerate the
comparison use `python3 -B "$p/census.py" --write`, then
`python3 -B "$p/register.py"` and `make catalogue`. The registration uses
tools/register_census_delta.py and routes only this prefix to the existing
fees vendored shard. census.json holds complete raw bytes, hashes, RELA
records, helper comparisons, data, unwind bytes and the negative build.
bodies.bin holds the unchanged post-ThinLTO STT_FUNC.

## Evidence

The sole direct caller found is 0x497abe0. It passes a stack triple at
rsp+0x118, zeroes the counter at rsp+0x128 and calls at 0x497b94e. The
decoded FDE spans [0x4816a20,0x4816e66), 216 instructions. The iterator
reads one byte, checks counter overflow at three sites and consumes
a balance map via 0x5898450. Empty input takes defaults with two empty
maps and zero volumes. The first error can prevent reaching later fields.
The visitor builds invalid-type arguments for the next two fields using
0x649b638 and 0x649ad78. Their slot +24 relative relocations resolve to
0x4d9c530 and 0x4d9c980, printing `tuple struct DailyScaledVlms` and
`struct ScaledAndRawVlm`. The map visitor uses 0x64b1a10 and 0x5941c70,
printing `a map or a sequence of tuples`. All three table headers, slots,
formatter bodies and literal bytes compare. Rust may fold identical
map formatters across key/value types. The Location at 0x649cef8 resolves
to serde_core/src/de/value.rs:1096:17 including the observed path length.

## Implementation and comparison

A separate consuming map iterator keeps dying_next out of line. A cold,
non-inlined map decoder restores the branch order. These are compilation
choices, not evidence that the original author used those attributes.
Removing just the cold hint gives 1,123 bytes. Both selected builds give
1,009/1,094 raw bytes equal. All 1,094 agree after placing 23 ELF
four-byte PC-relative fields with addend -4. Only those fields vary.
The verifier checks decoded operands and direct targets, records dynamic
GOT bindings, compares CFI, the personality slot and all 60 LSDA bytes.
It rejects a one-byte shift either way, any single-bit mutation, and
moving any one placement by one. Only this FDE has the same extent
and byte pattern outside the fields. Four Rust tests exercise omitted
fields, all 256 first bytes, both volume diagnostics and bin truncation.
These check the candidate, independently of the static comparison.

## Results and limitations

Eight supporting bodies compare after placement (568 bytes). The ninth,
B-tree dying_next at 0x51df460, has the right 938-byte extent but 780
residual bytes using the recorded candidate fields. Its displacement
positions differ. No identity claim for that helper, its data, the
second-level tree drop, indirect library implementations, other visitors,
whole component or integrated ELF. Next compare 0x4816260 with the
six-field perpetuals user record and the same two volume formatters.
