# RE-004 #3913 — ordered fill ledger writes through clone failure

Component fees. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision a23f92ba2bfefc8a20cf99d80eb5cc02cb7cb0c5. MIT.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 LLVM 22.1.2.
Only independent Rust runs. Static ELF interpretation, synthetic memory.

```sh
set -eo pipefail
p=research/work-items/RE-004-fee-active-scaling-rust-115; s=src/node115-fee-active-scaling; b=artifacts/node/115/hl-node;
q=$p/fill-ledger
mkdir -p work
set -eo pipefail
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -; echo "$x passed"
done
rustfmt --edition 2021 --check $s/lib.rs $q/driver.rs
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Offline logs: [offline.log](offline.log) includes ELF VA bytes, FDEs, resolved
edges, sample traces, exact fixture/output hashes and negative cases.
Follow-up to fill-route in src/node115-fee-active-scaling/lib.rs. That
packet assumed successful peer credit. Here check_ledger.py follows the
caller continuously from 0x3c105eb to 0x3c10aa0 or first stop, inside
[0x3c10000,0x3c1128e). No target code executed.

## Implementation and comparison

For each chosen user, observe 0x4717440 with the 20-byte key, both
0x3ee6280 return classes, then 0x4717c50. At 0x3c10834 and 0x3c1093e
the second argument is that result +0xa0 and the third is the saved
table key. 0x3f14bc0 supplies a word pointer. FillLedger abstracts these
five calls. Fixtures include shared pointers for identical users.

0x3c10847 and 0x3c10951 add stack +16 even for zero. Carry reaches
0x3c111ed or 0x3c11173 via the two cold blocks. Both call through
0x64e4ea8 to 0x4524e40 with (0,0x6493948) before writing. Assuming
unchanged stack and normal return, recomputing the sum still carries
and selects u64::MAX at stores 0x3c10852 and 0x3c1095c. A stop models
observation at call entry. Earlier stores persist there and at subsequent
clone failures. No rollback or unwind behavior beyond those points inferred.

## Results and limitations

Test results: dependency-free rustc edition 2021 opt0 and opt3 each
matched 1440/1440 traces across two selectors, three routes, two alias
patterns, six arithmetic triples, five stop choices and four clone cases.
Reversing lookup order changed 240 traces. Clearing the cell before the
overflow hook changed 312. Trace covers lookup user/key, overflow user
and prior value, allocation/copy/error or gross at packing, and final cells.
Seven tests and eight prior replays passed. Baseline make doctor, verify
and catalogue-check passed. No native comparison, masks, registration
or gate. Helper effects, credit production and later tallies remain open.
Next trace saved credit provenance at 0x3c105e6 and its incoming branches.
