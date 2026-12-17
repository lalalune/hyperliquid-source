# RE-004 #3913 — alternate fee row clone failure ordering

Component fees. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision f9fa81d308749bcc93d6b9a32cf2c6de513a2adf. MIT.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 LLVM 22.1.2.
Only independent Rust runs. Static ELF interpretation, synthetic memory.

```sh
set -eo pipefail
p=research/work-items/RE-004-fee-active-scaling-rust-115; s=src/node115-fee-active-scaling; b=artifacts/node/115/hl-node;
q=$p/fill-clone
mkdir -p work
set -eo pipefail
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -; echo "$x passed"
done
rustfmt --edition 2021 --check $s/lib.rs $q/driver.rs
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
readelf -Wr $b | grep 064df508
```

## Evidence

Change types: non-ui

Offline logs: [offline.log](offline.log) retains raw VA bytes, toolchain,
fixture and trace digests, mismatch totals and first negative example.
The caller FDE is [0x3c10000,0x3c1128e). Reuse the existing Python
fees_credit_caller_115 instruction interpreter, independent of its high-level
model. Imported memcpy slot 0x64df508 (GLOB_DAT memcpy@GLIBC_2.14).
No helper bodies executed. Names inferred.

## Implementation and comparison

Previously the Rust active scaler consumed a ready header. The independent
clone_fill_rows in src/node115-fee-active-scaling/lib.rs now models how
the other caller obtains one. From 0x3c1095f to 0x3c10aa0, including
0x3c11111..0x3c11136 and 0x3c11256..0x3c11264, side +0x60 equal to
2^63 suppresses even malformed lengths. Otherwise +0x70 supplies length.
The high-bit test before the unsigned size comparison excludes lengths
that wrap when shifted. The greatest valid count is 2^58−1. Error calls
pass alignment zero for bad size and eight for null allocation, both
with the low 64 bits of byte size. Empty present rows receive address 8.

## Results and limitations

Test results: opt0 and opt3 edition 2021 dependency-free rlib each matched
750/750 traces (5 tags × 2 sources × 25 lengths × 3 allocation results).
Checking only wrapped size corrupts 240. Seven tests and five earlier
replays checked before refreshing live source digest. Baseline make verify
reported unrelated risk-candidate-scan digest mismatch and catalogue-check
reported stale README.md. No allocation validity, native identity, masks,
registration or gate claimed. Next check call packing and cleanup at 0x3c10bc9.
