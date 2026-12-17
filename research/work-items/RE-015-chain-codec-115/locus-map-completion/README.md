# RE-015 #3909 • Locus map completion through pdl

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8385ddd79671d4421f4b9987e1e90e6ec953403c.

## Reproduce

From repository root at this change on Linux x86-64 with Rust 1.95.0,
Python 3.12, Capstone 5 and binutils run

```sh
q=research/work-items/RE-015-chain-codec-115/locus-map-completion
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log records versions, source and lock hashes, tests, two optimized
object builds and selected static instructions with bytes in ELF VAs.
Capstone consumed the full FDEs [0x1f7e100,0x1f82681) and
[0x4112920,0x4116e5e). At the no-next-key exits 0x1f7e2e3 and
0x4112b03 the replay follows seven successive present branches, reading
each missing arm through its formatting call and template 0x4325c4.
The fifth successful branch leads to the sentinel 4 comparison against
the byte written by the json-chn-field reader. Only a populated slot
reaches the pdl guard. Error formatting precedes position correction.

At successful assembly 0x1f816ea and 0x4115efa load those same stack
bytes and store at +0x22fa and +0x21aa. Subtracting the respective
copy sources +0x1760 and +0x1610 yields +0xb9a in both 0xba0 records.
The projection assumes all intervening fields succeeded. It does not
initialize neighboring bytes or depend on resolving the indirect copy.

## Implementation and comparison

Previously read_chain_field stopped at the slot. Independent MIT Rust in
src/node115-chain-name-codec/src/locus.rs now checks the required prefix
and projects the chain store. The probe feeds actual decoded chn reads
and compares 64 presence combinations times five slot states at both
sites against the extracted error messages or a canary-filled record.
640 matched. Message, offset and tag mutations failed. Earlier 3,060
reader cases and both complete 558-byte visitor bodies replayed unchanged
without masks, with 25 tests, formatting and Clippy passing. The older
visitor record retains its historical source hash. No captured execution,
new compiled window, full-map ABI, cleanup, helper closure or gate claim.
Next resolve the sequence separator and invalid length handoff at index 5.
