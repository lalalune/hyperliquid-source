# RE-002 · MessagePack field, variant and unit dispatches

[41 complete numeric decoders](linked-code.bin) match all 37,175 bytes of Linux x86-64 #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The original objects matched 34,587 bytes and the [switch placements](../RE-002-node115-rmp-tables-link/) reached 34,970. The new placements add 2,205 equal bytes beyond those switches. The [report](linked-comparison.json) retains all 41 original IDs, caller and visitor evidence, linked and original hashes, and the 26 outstanding IDs.

These are 30 variant identifiers and eight field identifiers from the [JSON census](../RE-002-node115-rmp-serde-json-monomorph-census/), plus three unit visitors from the [standard library census](../RE-002-node115-rmp-serde-std-visitors-census/). They are outside the [1,117 earlier numeric dispatches](../RE-002-node115-rmp-number-link/) and [four two-field helpers](../RE-002-node115-rmp-recursive-link/).

## Placement evidence

Rebuild the three locked harnesses and check the exact sections, complete FDE ends and original relocation lists for the remaining 67 dispatches. Recheck the prior 33-, 53- and 63-cell switch tables. Exclude the measured functions as candidate callers.

* The [numeric caller search](../RE-002-node115-rmp-number-link/rebuild.py) finds a separate, fully decoded parent with a reference through the numeric decoder's GOT slot, one short-read descriptor and direct calls to other methods. The two prior Serde method censuses supply independently qualified visitor types for these other targets. Check all 28,184 external body hashes and their references to the formatting helpers, message and error constructor.
* Require a single parent binding of the appropriate type supplying one address per needed method. The three unit variants handle unit locally. The 38 identifier dispatches inline an unsigned range check. Only an identifier type belongs to that arm. The same caller's remaining methods supply the formatting thunk and error constructor.
* The compiled range string fixes the upper bound. The parent determines `field` or `variant`, following `serde_derive 1.0.229/src/de/identifier.rs` lines 377–389. Eight field identifiers share a code shape with a compiled variant. This selects a matching string descriptor following the parent's visitor table in relative read-only data. The closest following-group Expected table to that descriptor must have the 16-byte string-reference layout, alignment eight, and a dynamic pointer to an independently matched Expected formatter.

The first eligible string vtable after the visitor gives four unequal bytes across `33eee90` and `3412930`. Selecting by descriptor proximity within the same forward candidates resolves both. The report retains the first candidate and mismatches. This ordering is an empirical placement rule for the measured cohort. No measured operand supplies its destination.

All 289 PC32, 381 PLT32 and 38 GOTPCREL fields, including 96 prior switch fields, are compared in the complete raw bytes without masks. Shifting every destination by eight bytes rejects every field with 726 unequal bytes. The remaining 25 other shapes and one identifier lacking a complete independent binding (`4c24fb0`) stay uncredited.

## Offline replay

Use the [shared-field packet](../RE-002-node115-rmp-inner-shared-link/README.md#offline-replay) to compile the three harnesses with Rust 1.95.0. Preserve its shell variables and use Python 3.14 with Capstone 5.0.7 and pyelftools 0.33. External visitor anchors use the committed source archives from the [defaults](../RE-002-node115-serde-core-visitor-defaults-census/), [layouts](../RE-002-node115-serde-core-visitor-layouts-census/) and wave 3 ThinLTO packets. No executable is run.

```sh
packet=$r-rmp-identifier-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -B "$packet/rebuild.py" "$tmp/target/$target/release/deps"
```

Two builds in different target directories gave the same digests.

```text
6c955319864f6c762d320dec6b1e428049ce59b83c53f6272b01b1263d220d88  linked-code.bin
7ce665cde0f13df28607f6de83c5ad2b2076ca4e6716068a4109e538a87dd452  linked-comparison.json
```
