# RE-005 #3912 action-wire delayed TWAP order

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on a7605200508e2bc61fb8a361231de85c2259c848. Independent MIT Rust in
src/node115-signed-action-four-field/src/string_record.rs, tested SHA-256
4fbfcb54c0677430e1df85b0e4c129136081db85bf3d48cff1d9ac67acde35ce.

## Evidence

Change types: non-ui

Proof of change: the delayed caller pair documented in twap-cancel-native
now accepts the adjacent tag 0xaa. At ELF VA 0x2bcbbf0 the word minus
134 selects slot 36 at 0x60966c. Arm 0x2bcc49f skips eight bytes and
calls 0x28bd1a0 at 0x2bcc504. Offsets below include that tag.

* 0x28bd1be and 0x28bd50f test the word at +8 against 2^63+1.
  Equality omits details entirely and reduces the outer field count.
* 0x28bd253..0x28bd280 loads asset +80 (u32), flags +84/+85/+86,
  raw size +64 and minutes +72 (both u64). Size goes to 0x41c57f0
  with a sign branch at 0x41c57fe. In the selected domain the size
  string corresponds to dividing by 10^8 and removing fractional
  trailing zeros, consistent with RE-010-node115-twap-action-wire.
* 0x28bd570 passes the same body to 0x292bc40. Comparisons at
  0x292bcbf and 0x292bd34 use 2^63 at +8 and +40 for independent
  nil fields. Otherwise 0x292c439..0x292c44f reads the trigger price
  pointer, length and flag (+16/+24/+32). The second string pointer
  and length at +48/+56 feed 0x25e8bf0 at 0x292bd63.

Test results: before.log preserves the base summary and first failure
(run compare.py against base src). All 320 valid requests were rejected.
Now 160/160 paired writer results agree and 320/320 Rust results match.
The 32 combinations of envelope flags cross five optional shapes, with
16 sizes including zero, all fractional scales, whole numbers and
2^63-1. Inputs include stale inactive descriptors and string lengths
0/1/31/32/255/256. 2144/2144 malformed requests rejected. Tests cover
every truncation below 87 bytes. Both profiles passed 32 tests.

Runtime logs: offline.log contains FDE ranges, raw instructions, table
bytes, inner MessagePack and delayed hashes. Text offsets are VAs minus
4096. tests.log removes the checkout prefix.

## Reproduce

From repository root on Linux x86-64 with versions in offline.log and
unchanged Cargo.lock. The type-only-and-schedule driver uses the existing
offline x86 subset model and wei-record-dispatch rustc --edition=2021 -O
build of the account-vault-records probe.

    p=research/work-items/RE-005-node115-delayed-action-wire/twap-order-details
    python3 "$p/compare.py" | diff - "$p/offline.log"
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Successful preallocated writes only. Bounds, invalid flags and exclusion
of sizes with the sign bit set are adapter choices. No captured execution,
compiled comparison, masks, helper or relocation closure, or gate request.
Next trace the writer error return before details after a size write failure.
