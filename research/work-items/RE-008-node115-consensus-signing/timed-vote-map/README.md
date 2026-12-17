# RE-008 #3926/#3928 · Timed vote counts at the compact boundary

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on main `767b018d9e383137547e8032481b41516ccd5719` with the
new `src/node115-consensus/tests/timed_vote_map.rs`. MIT.

## Reproduce

From the repository root with the authenticated artifact and locked local dependencies

```sh
make index fde-index
d=research/work-items/RE-008-node115-consensus-signing/timed-vote-map
bash "$d/check.sh"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[Before](before.log) records the existing TC test and missing new target
on the initial main checkout. The later pull left these signing paths
unchanged. Main already checks duplicate selection through 66 inputs,
[tree traversal](../../RE-008-node115-block-certificate-caller/timeout-tree-order/README.md)
and [size](../../RE-008-node115-block-certificate-caller/timeout-size/README.md)
separately. PR #11149 tested removal and reinsertion on a standalone
map. This independent test connects TC construction to both passes of
block signing across the 250/251 count change. No production fix needed.

## Evidence

[Offline log](offline.log) includes tool versions, hashes and selected
instructions decoded from FDE starts at link-time ELF VAs. At 0x5960255
and 0x5960265 the 104-byte row projection precedes normalization.
Given [stable key order](../../RE-008-node115-certificate-long-sort/README.md),
the final equal pair compares 16+4 key bytes at 0x5b2e350, swaps the
later row into the earlier slot and reaches the count store at 0x5b2e5aa.
Above 64 compacted rows 0x4dbf9bd sets the signed-minimum tag. Both
+0x80 callers select the tree arms via subtraction overflow.

The writer at 0x51ffde0 reads count at +16, emits 20 key bytes then
the row round, eight compact words and a raw recovery byte. The counter
at 0x5200810 charges the prefix via 0x5822b90 before the checked +20
at 0x58223a0. Starting three bytes below u64::MAX leaves exactly the
prefix charged when the address fails. Rust models this branch as None.

| 251 synthetic inputs | Count bytes | Map size | Counter after failure |
| --- | --- | ---: | --- |
| Distinct final address | fb fb 00 | 3 + 251 × 30 = 7533 | MAX |
| Last address repeats 249 | fa | 1 + 249 × 30 + 62 = 7533 | MAX − 2 |

Four words 2^32 through 2^32+3 add 32 bytes to the replacement.
Both full 7600-byte frames and both partial counts passed in debug
and release. Substituting the winning round 250 for the replacement's
249 in a temporary test adapter preserved size and failed at offset
7557 (66 + 1 + 249 × 30 + 20), as required. Vendor cfg warnings remain.

Only rebuilt Rust ran. The row adapter is test-local. No claim about
admission of duplicate inputs, signature validity, native panic behavior,
compiled identity, masks, registration or gates. Next trace the native
handoff from the constructed TC into the composite parent.
