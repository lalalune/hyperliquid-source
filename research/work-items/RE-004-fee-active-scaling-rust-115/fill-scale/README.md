# RE-004 #3913 — fill replacement, scaling and saved credit

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 24ff06f830bc92328f212a63598d8495e41a0d38. MIT.

## Reproduce

Repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0
LLVM 22.1.2. Static decoding with synthetic memory, only Rust runs.

```sh
mkdir -p work
set -eo pipefail
p=research/work-items/RE-004-fee-active-scaling-rust-115
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -; echo "$x passed"
done
q=$p/fill-scale
rustfmt --edition 2021 --check src/node115-fee-active-scaling/lib.rs $q/driver.rs
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: fill-ledger required a precomputed word. Independent
fill_base and fill_amount in src/node115-fee-active-scaling/lib.rs
now produce it. Inside FDE [0x3c10000,0x3c1128e), start after the
0x434f660 call at 0x3c1029b or directly at 0x3c102ba. Observe the
two conditional moves selecting r13, inject the mode returned from
0x3d4e450, then follow the decoded branches. Mode zero preserves r13.
One uses high-half multiplication by 0xcccccccccccccccd shifted by 2
(unsigned fifth). Others reject high-bit inputs at 0x3c1123a, multiply
signed conversion by state +0x1c8 and zero nonfinite products. Finite
positive results truncate with signed saturation. The high half from
0x431bde82d7b634db times r11 shifted by 18 yields the million-unit
quotient at 0x3c105e6. Tests use a valid index, empty tree and empty
first map. No assumption of reachability for every injected return.

Runtime logs: [offline.log](offline.log) records ELF VAs, bytes, helper
edges, constants, input and result digests and sample rows. The static
oracle uses the existing instruction interpreter, never its fee model.

## Results and limitations

Test results: dependency-free edition 2021 opt0 and opt3 each matched
2368/2368 base, scaled and credit or failure observations. Inclusive
proposal limit broke 256, allowing infinities broke 90. Seven focused
tests and nine prior replays passed. Baseline make doctor, make verify
and make catalogue-check passed. No binary match, normalization, gate
or registration. Helper bodies, unwind effects and earlier selection
remain open. Next connect classification to route and ledger effects.
