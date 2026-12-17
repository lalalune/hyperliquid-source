# RE-006 #3915 · First spot order product limits

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `1ea8993f74015a72e62f4db038bac89fd5754044` with this change.

## Evidence

Change types: non-ui

Proof of change: The prior RE-010 order-group-admission/spot-trigger
projection ends at 0x517c25e. In
`src/node115-order-group-admission/src/conversion/consumer.rs`,
`SpotChecked::price_route` now continues through the first spot limit
product decisions. The crate uses std only. The perp price route has
separate table and helper logic. This change leaves prepared grouping,
storage, priority, registry and scaling intact.

Runtime logs: [offline.log](offline.log) contains static xrefs, instruction
bytes, decoded branches, table data, corruption result and comparison output.
[cargo.log](cargo.log) records the crate tests. Replay from repository root.

```sh
p=research/work-items/RE-006-node115-part-orderbook-05-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-order-group-admission/Cargo.toml --target-dir work/p05target
python3 "$p/verify.py" > work/p05-replay.log
diff -u "$p/offline.log" work/p05-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Test results: doctor and verify passed on base. 14 unit and 9 integration
tests passed. The verifier compiles the real library and probe with rustc
1.95.0 -O. All 21 static comparisons passed. Inputs are tag, selector,
side, price, lots and reference. Rejection output shows the first 16 bytes
of 112 compared. Replacing the first signed table entry with the second
valid displacement failed the edge check. An initial verifier run stopped
on a misindexed CIE encoding byte, corrected to +16 for the zR CIE.

## Observations

The verifier reads four actual PC-relative signed FDE ranges and checks
linear instruction spans, then checks focused branch destinations.
0x593269f calls 0x517c040. The earlier 0x517c21a call to 0x5af1ba0
rejects zero R8 with 0x62, excluding the later zero bypass for this path.
After client ID validation, the byte from row +53 is XORed with one.
The indirect call at 0x517c278 resolves via RELATIVE 0x64e4e90 to
0x3c11570. Its RAX moves into RSI before the tag comparison.

Tag two uses the low variant byte and signed offsets from 0x91d200.
Entries 0 and 2 load ten, 1 and 3 load one, and 4 stores only 0x85.
The two conditional moves at 0x517c474 and 0x517c47b select the larger
of RSI and the saved price. Unsigned multiply by lots rejects overflow
or a result above 1844674407370955161 with 0x6d. This path reaches
the common +8 store without defining XMM0 after the query.

The second multiply uses the original price. The first bound proves
that the product fits and is below 0x7ffffffffffffffe. Equality with
the remaining weighted bound (50000000000000 times one or ten) passes
to 0x517c5a7. Above it, 0x6c stores the bound divided by the double
at 0x458cd0 (100000000). The static oracle uses decoded immediates,
two separate arbitrary-precision products and the extra signed ceiling.

## Interpretation and limits

Reference, side and classification are inferred roles. The query result
and XMM0 residue are external snapshots. The probe constructs the prior
success state directly, including synthetic extreme operands for arithmetic
isolation. End-to-end reachability of those extremes is unknown.
Non-two tags stop at 0x517c409. Classification, later tick checks,
rejection cleanup and book mutation remain beyond this edge.
Only selectors 0 through 4 are modeled. No captured execution, normalization,
compiler identity window, registration or gate credit is claimed.
