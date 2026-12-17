# RE-010 · Ordinary spot placement status and ID effects

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

How does 0x23e88a0 report a no-fill placement to 0x22e9c23?
This joins the [entry checks](../RE-010-node115-exchange-spot-book-entry/),
[first maker and resting gates](../RE-010-node115-exchange-spot-rest-risk/),
[append](../RE-010-node115-exchange-spot-append/) and
[description](../RE-010-node115-exchange-spot-description/) paths.

## Observations

0x23e8e90 calls 0x23f0a80. A rejection has the signed minimum
at the start of the reply. For a prepared limit with default extras,
0x23e9010 reads exchange +0x38 into RBP and writes its saturating
successor. This is independent of the possible increment at
0x23f13ac. The two counters below start at 777.

| Result | Counter on return from insert | ID in description | Final counter |
| --- | --- | --- | --- |
| Early rejection such as halt | 777 | 777 | 778 |
| Cap, price or reservation rejection | 778 | 778 | 779 |
| Resting with no fills | 778 | 777 | 778 |

0x23e92a6 constructs the rejection description through 0x23da5f0.
0x23e92ab..0x23e92d6 uses index two for the allocated quote
name and the low reason for a high-bit scalar. The table begins
at 0x5ee480. The observed mappings are 0 to 17, quote minimum
to 18, 5 to 21, 6 to 22, 8 to 23, 18 through 20 to 30 through
32 and 23 through 26 to 35 through 38. The event uses the
original price and lots. TIF 3 displays Market. TIF 4 displays
Limit in its rejection despite setting the insert descriptor's
market flag.

Both paths use 712-byte records. Rejection appends a tag-three
status then a second tag-three record with signed minimum plus
two at +8. Success first writes the level change (two),
processes the empty fills through 0x22f09c0, then appends
the two status records at 0x23e99d8 and 0x23e9a2e. Its first
status has +0x108 set and +0x129 zero. The last record at
0x23e9b7a has tag ten, empty collection and asset at +0x28.
The no-fill reply has an empty fill vector, the allocated ID,
original client option and a set priority-check byte at +0x51.

## Reconstruction and checks

`src/exchange/src/spot_placement_events.rs` implements
`Exchange::start_spot_limit`. The typed events preserve the
sequence above. Rejections share the status table conversion
with `perp_order_ids.rs`. The regression in
`src/exchange/tests/spot_orders.rs` places three sequential rows
against a single exchange and checks ID, count and hold effects.

Run `python3 -B research/work-items/RE-010-node115-exchange-spot-placement-events/verify.py`.
The static interpreter runs from entry to return, including the
insert, empty-fill processing and descriptor code. It uses the
linked packets' input layouts and copy, formatting, allocation,
level, ID and user-index boundaries. Each successful insertion
uses a preallocated empty level. The first halt attempt inherited
an unhalted quote from the post-allocation fixture. The probe now
sets the byte explicitly before the insert checks it.

The projection includes rejection tag or zero, both counter
observations, open count, ordered event tags, success ID, client,
resting flag and last asset, status discriminator, marker, code,
time, owner and the description fields. Rust recovers the inner
counter from the rejection ID or final success counter. It
projects +0x108 from the successful reply. Pointers, inactive
fields, unused record suffixes and detailed market error bodies
are omitted. The earlier entry packet checks live price and minimum
payloads. The projection bytes agree for 1,476 cases including
71 resting successes. All 20 mutations change the result.
See `records.json`, `validation.txt` and the raw comparisons
in ignored `work/exchange115/spot-placement-events/`.

This path excludes builders, preset IDs, trigger rows and paired
execution. A surviving crossing returns its allocated pending
order for the maker loop. Nonempty fills, deferred consumption
and timed copies of the outer caller remain open. No full-scope
milestone or machine-code equivalence follows.
