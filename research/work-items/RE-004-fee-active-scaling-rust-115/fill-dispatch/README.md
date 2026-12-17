# RE-004 #3913 — direct fill amounts and saved clone cleanup

Component fees. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 64c74a60e015e241b544dfcd921e25c16c539f62. MIT.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 LLVM 22.1.2.
Only independent Rust runs. Static ELF interpretation, synthetic memory.

```sh
set -eo pipefail
p=research/work-items/RE-004-fee-active-scaling-rust-115; s=src/node115-fee-active-scaling; b=artifacts/node/115/hl-node;
q=$p/fill-dispatch
mkdir -p work
set -eo pipefail
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch; do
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

Before this change the only Rust SecondaryEntry constructor in this crate
used checked ×100. The independent fill_distribution in
src/node115-fee-active-scaling/lib.rs now takes a selected side prefix.
0x3c10637..0x3c10645 skips exactly kind 2. Assume intervening operations
return with stable side and kind at 0x3c1095f. The fill-clone replay feeds
0x3c10aa0..0x3c10bce. RCX points at rsp+0xc8 at the direct call to
0x3c1ae50. The primary tag uses the low kind bit. Gross, rebate and
protocol come directly from side +0x98/+0xa0/+0xa8. Secondary +0x78
becomes argument +0x40 without rescaling. Use the secondary-entry packet's
RCX to R15 proof, assume earlier calls return and interpret the actual
0x3c1b121..0x3c1b162 guard and cursor arithmetic. Inactive bytes excluded.

The LSDA row [0x3c10baf,0x3c10bce) selects 0x3c11264 with action 0.
After poisoning the stack argument with zeros, compare the normal path
at 0x3c10bce and landing pad through their respective release frontiers.
Both test twice R12 and pass R13, R12 shifted by five and zero via
0x64df4a0 to 0x635de30. The clone bound excludes any other high-bit
count. Even a zero secondary amount can require freeing a nonempty clone.

## Results and limitations

Test results: dependency-free edition 2021 opt0 and opt3 each match
1,125/1,125 traces (5 kinds × 3 headers × 5 lengths × 5 amounts × 3
allocation results). Injecting ×100 corrupts 288 traces. Seven tests and
six previous replays precede the live digest refresh. Boundary probes
include synthetic invalid states. No full caller reachability, allocator,
native identity, normalization, window registration or gate claimed.
Next connect the earlier subtraction and ledger add stops to clone entry.
