# RE-004 #3913: the fee updates of a user and its sub-accounts

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

`Exchange::fee_updates` in `harness/l1/src/exchange.rs` is equal to all three copies in the node outside the
relocation fields, with an equal unwind program and equal call sites (20,040 B):

| copy | bytes | fields | exchange layout |
| --- | ---: | ---: | --- |
| `0x2beafb0..0x2bec9c8` | 6,680 | 80 | first |
| `0x54c2af0..0x54c4508` | 6,680 | 80 | first |
| `0x54c4510..0x54c5f28` | 6,680 | 80 | fields from +0x7c8 are 0xb70 further |

One generic source gives both layouts (`Exchange<[u64; 0]>` and `Exchange<[u64; 0x16e]>`). The first two copies are
the same function in two codegen units, so one compiled body stands for both. No other function has either shape
and both one-byte shifts fail. The behaviour was described before in
RE-004-i3913-per-user-fee-rate-triplets-emulation-115 (`src/node115-fees/src/rate_selection_triplets.rs`). This
packet adds the source form.

## What the source form settles

1. A user in the set at +0x3ca0 gets no updates.
2. The 14-day volume is summed over the user and then its sub-accounts. Spot volume counts twice when the tracker
   says so. On chain 2 only the perp DEXes with collateral 0, 18, 44, 53, 55, 58, 59, 60, 108 or 109 count.
3. The highest VIP tier reached lowers all four rates and gives the scale. The highest maker tier reached lowers the
   two add rates.
4. The stake share is 0 for a staking account. Otherwise it belongs to the linked trading user, if there is one. It
   is delegated stake minus what the four stake uses need beyond the free balance, as basis points of the supply. An
   error in one of the uses gives 0 and is dropped.
5. Staking lowers positive rates only.
6. A trial in the old state is applied last. It ends as `NotUseful` when no trial rate is below the plain one, and as
   `Expired` when `today` is after its last day. Its last day still counts. The control `last_day_ends` ends it one
   day earlier and does not match.
7. An update is written for each sub-account whose state differs from the new one, then for the user.

Four forms were needed for equal bytes and are likely the original ones: the volume iterator is made before the
total, the new trial is a variable of its own that is stored after the trial block, the discount is a closure applied
to each of the four fields, and the small form of the two-way map has its own lookup function and is not the first variant.

## Commands

```
bash research/work-items/RE-004-fees-update-triplets/build.sh
python3 -B research/work-items/RE-004-fees-update-triplets/census.py
```

rustc 1.95.0, ThinLTO, 16 codegen units, overflow checks, jemalloc. The two builds are identical. `census.py` uses
the comparator of RE-004-fees-tracker-readers and `offline.log` is its output. Nothing here runs the node.

## Limits

- Callees are bound by address and get no credit. The state reader 0x3c18260, the volume window 0x3674670, the
  delegated stake 0x4221a90, the stake requirement, the overflow reporter 0x4524e40 and the error destructor are
  short stand-ins here. `offline.log` marks each callee that differs.
- Source locations differ: line numbers, the file name behind 0x43f0ec and the path of the indexmap source.
- `Error` has the size, alignment and tag count of the node's error and nothing else. The functions in the two
  `other.rs` files only keep the map helpers out of line. They claim nothing about the node.
- Type and field names are inferences.
