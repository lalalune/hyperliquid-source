# RE-004 #3913 — fill credit selection before clone

Component fees. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 978dbd6d9a702eccaebd72dd8cf784369fd891b1. MIT.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 LLVM 22.1.2.
Only independent Rust runs. Static ELF interpretation, synthetic memory.

```sh
set -eo pipefail
p=research/work-items/RE-004-fee-active-scaling-rust-115; s=src/node115-fee-active-scaling; b=artifacts/node/115/hl-node;
q=$p/fill-route
mkdir -p work
set -eo pipefail
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -; echo "$x passed"
done
rustfmt --edition 2021 --check $s/lib.rs $q/driver.rs
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Offline logs: [offline.log](offline.log) contains original ELF VA bytes, FDE
check via check_clone, call edges, fixture and output hashes and negative case.
The existing fees-credit-caller-115 packet identifies the caller. This adds
a Rust route to the previous fill_distribution entry in
src/node115-fee-active-scaling/lib.rs.

## Implementation and comparison

Inside [0x3c10000,0x3c1128e), replay the stride at 0x3c1004f then
0x3c105eb through selection. The low byte at stack +8 selects the second
0x128-byte record when nonzero. Kind 2 jumps to 0x3c10bed before the
index check. Other kinds use table[index]+8 (32-byte stride) or pass
index/count to 0x1680cbf at 0x3c11215. Assume a valid slice and the saved
index. Synthetic invalid indices probe this local check only.

With stack +12 zero, the peer lookup at 0x3c106ce requires gross after
optional saturating subtraction to strictly exceed the secondary amount
(zero if absent). Falling short bypasses both lookups but still packs
distribution at 0x3c1097d, 0x3c1099e or 0x3c109b9. With nonzero flag,
only the selected user reaches lookup. The oracle observes the first
lookup argument then resumes at 0x3c10855 assuming peer success. Both
call 0x4717440 with user at record +0x100. Names inferred.

## Results and limitations

Test results: dependency-free rustc edition 2021 opt0 and opt3 each
matched 1680/1680 traces. Inclusive comparison broke 104. Seven tests
and seven prior replays passed. Baseline make doctor, verify and
catalogue-check passed. No native comparison, masks, registration or
gate. Flag production, lookup bodies and intervening stores excluded.
Next connect the two checked adds to clone entry.
