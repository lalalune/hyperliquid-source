# RE-004 #3913 — price selection through the first ledger decision

Fees. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 9494662dfc0034f2e5f31e35a0a22bb4e9e6a9c2. MIT.
Rust source src/node115-fee-active-scaling/lib.rs SHA-256
bea4689eded0d69215e0ac240e93cb29a1a274f5f19ffeb3162e607ac39f9863.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 LLVM
22.1.2 edition 2021. From the repository root, offline. Synthetic
memory and static instruction evaluation. Only Rust builds run natively.

```sh
set -eo pipefail
mkdir -p work
p=research/work-items/RE-004-fee-active-scaling-rust-115
q=$p/fill-pricing
python3 -B tests/test_fee_active_scaling115.py
for x in distribution-release/replay secondary-entry/replay primary-frontiers/check_primary credit-stops/check_credit row-credits/check_rows fill-clone/check_clone fill-dispatch/check_dispatch fill-route/check_route fill-ledger/check_ledger fill-scale/check_scale fill-classification/check_class spot-fill/check_spot; do
python3 -B $p/$x.py | diff -u $p/${x%/*}/offline.log -; echo "$x passed"
done
python3 -B $q/check_price.py | diff -u $q/offline.log -
rustfmt --edition 2021 --check src/node115-fee-active-scaling/lib.rs $q/driver.rs
sha256sum -c $p/MANIFEST.sha256 $q/MANIFEST.sha256 $p/spot-fill/MANIFEST.sha256
```

## Evidence

Change types: non-ui

Proof of change: previously FillMarket::prepare needed an externally chosen
base and fill_base took a proposal. FillPricing::price_fill now reconstructs
both from the fill suffix, market table and logical sorted collections.
The driver joins these projections. The comparison follows actual nested
helper instructions from caller entry without injecting lookup, scaler,
mode or classification results. See fees-credit-caller-115 and
exchange-token-decimal-scaling-115 for earlier separate checks.

Runtime logs: [offline.log](offline.log) records ELF VA bytes, edges,
visit counts, samples, stream hashes, builds and mutation differences.
Within [0x3c10000,0x3c1128e) the suffix at +592 supplies price, index,
multiplier. Row bounds precede pricing. Quote (row +8) zero or a set
hit at state +0x350 chooses price times multiplier. On miss, base
(row +0) membership at +0x338 chooses value times multiplier, else zero.
Both products reject values above 0x7ffffffffffffffe. Names are inferred.

## Implementation and comparison

State +0x298 is a value map. Fixtures use a null tree, a four-key leaf,
and a five-slot ring with head four and length four. Both ring search
sites enter [0x45547e0,0x4554901). The value miss slot 0x64e7168 enters
[0x3c49360,0x3c49433). This computes ten raised to row zero byte +73
minus selected byte +72. Underflow and power overflow reach distinct
locations. Even key zero needs a row on this miss path.

Only the quote path calls [0x434f660,0x434f789). Its divisor uses both
bytes of the selected row, except key zero uses one without reading it.
On product overflow the helper retries with division first, discarding
the remainder. A second overflow leaves the original. Successful
proposals must also pass the strict limit at 0x3c102ad. The driver
compares the resulting base at 0x3c102ba, scaled and credit stack words,
ledger key and current-user lookup versus distribution without lookup.
Fixtures use zero gross and no map entries in classification. Failure
comparisons use the first stop site (token combines the two references
to 0x64768d8). The evaluator checks decoded lengths against Capstone.

## Results and limitations

Test results: 2,162/2,162 traces matched at both opt0 and opt3. There
were 1,100 mode calls, 99 divide-first retries, and two entry bounds
stops. Allowing i64::MAX changed 42, dropping the retry changed 20 and
using the selected upper decimal on fallback changed 323. Seven focused
tests and twelve earlier replays passed. An interim verify before the
live source hash refresh reported lib.rs digest drift. The manifest was
refreshed after replay. The earlier spot-fill baseline catalogue status
is corrected in that packet.

No new dependency, native placement, masks or gate. The compared price
helpers already have assets and foundation windows. Valid immutable
sorted keys assumed. This covers selected entry paths only, excluding
panic internals, unwinding and writes after the first decision. Next
connect nonempty ledger and clone paths to the priced input and compare
the packed distribution argument at its actual call.
