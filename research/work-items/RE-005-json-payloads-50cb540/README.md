# RE-005 #3912 · JSON payloads and their Serde specializations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree ce713eb66c. Can the same named iterator that reproduces the
[compact cap and fee collectors](../RE-005-map-collectors-50548f0/) also explain
the remaining named template and role payloads, tagged writers and map collectors?
The Rust model is the locked RE-010 serializer harness with that packet's
scratch patch. No new type names are inferred from string proximity.

## Evidence

The [two-build replay](offline.log) covers 19 complete .text FDEs with
distinct target hashes, 15 distinct object text hashes and zero raw-equal
functions. All 19 qualify outside their own ELF relocation fields.
24,230 bytes compared, 22,824 raw equal, 22,586 of 22,586 fixed bytes equal.
Only the following 1,765 bytes belong to action-wire. Addresses throughout
are ELF VAs with exclusive ends.

* TemplateInstance at 0x50cb540..0x50cb96d. The compiled field writer
  at the 0x5131410 comparison loads namedOutcomeTemplateInstance and
  calls the selected symbol at 0x5131466. A second call is at 0x504ee9f.
  The target writes id (0x91b2d9) before keywordToValue (0x91c142).
  It loads the string pointer and length at offsets 8 and 16, then
  distinguishes the signed minimum word at offset 24 by negation
  overflow at 0x50cb683. The other branch handles a zero length at
  0x50cb6b3 and scales rows by 48 at 0x50cb6e7. The tree and split
  ring model with two text values agrees through collect_seq at
  0x50cb747 to 0x502e380. Indentation overflow at 0x50cb556 takes
  the panic path at 0x50cb953. The memcpy slot is loaded into rbp at
  0x50cb7ab before the register call at 0x50cb7d8.
* AuthorizeAqav2RoleAction at 0x50d54a0..0x50d5758. The Action arm
  at 0x4d89797 supplies Action, AuthorizeAqav2Role, type and
  authorizeAqav2Role before the call at 0x4d897f6. The writer opens
  two fields through 0x5115e30. It passes the payload base for token
  at 0x50d5514 and loads the role byte at offset 8 at 0x50d552d.
  At 0x50d55e9 the value 1 selects treasury (8), the other valid
  discriminant selects technical (9). The error path calls the
  syntax helper via 0x64e0b08 to 0x5c54800. This is writer evidence
  only. No invalid Rust enum was constructed.

The remaining 22,465 bytes are foundation / vendored-crates. Each
variant site is checked against the parent's compiled instructions,
jump table, literal operands, and the PLT32 reference to the selected
writer. For compact JSON the last column of calls in the table traces
through that writer to the collector. Only the extent column is counted.

| Key | Variant site | Compact call or pretty payload destination | Extent |
|---|---|---|---|
| setMarginModes | 0x36a89d8 | 0x45f5370 | 0x47260d0..0x47264ff |
| setOpenInterestCaps | 0x36a8d98 | 0x45efa60 | 0x4724dc0..0x47251ef |
| setDeployerFees | 0x36a901e | 0x462a1c0 | 0x472b4e0..0x472b90f |
| setMarginTableIds | 0x36a9055 | 0x45fd0f0 | 0x4722d00..0x472312f |
| setOpenInterestCaps | 0x519de98 | 0x502f2d0 | 0x511c6c0..0x511caef |
| setDeployerFees | 0x519e11e | 0x5005ef0 | 0x5119890..0x5119cbf |
| xx | 0x53c0068 | 0x4fffa00 | 0x5119cc0..0x511a0ef |
| o | 0x53c126a | 0x50fc010 | 0x511a830..0x511abf9 |
| W | 0x53c146e | 0x4dfe400 | 0x511c100..0x511c4c3 |
| ggg | 0x53c1fcf | 0x5007750 | 0x511da00..0x511de2f |
| setMarginModes | 0x519cbc8 | 0x512d3db | 0x5056be0..0x5057201 |
| setMarginTableIds | 0x519d245 | 0x51214cb | 0x50533a0..0x5053a0f |
| iii | 0x53b0578 | 0x511bc89 | 0x50048a0..0x5004ff2 |
| n | 0x53b133c | 0x512c29b | 0x5063970..0x506402c |
| c | 0x53b147f | 0x511b08b | 0x50242a0..0x502487a |
| j | 0x53b1ac1 | 0x512649b | 0x503c160..0x503c853 |
| ggg | 0x53b273f | 0x5129449 | 0x5040bd0..0x5041322 |

## Implementation and comparison

[census.json](census.json) records the FDE extents, CIE and CFI,
source offsets in [bodies.bin](bodies.bin), hashes, every relocation
and decoded destination. Matching linked symbols have the same sizes,
CIE bytes and CFI instructions with no LSDA. The 411 four-byte operands
have addend -4. The verifier checks 306 PLT32 calls and 34 GOTPCREL
pointees against the corresponding compiled callee outside its own
relocations. Another 17 GOTPCREL operands resolve to the memcpy import.
PC32 covers 21 literal operands including the decimal lookup table,
plus 33 Rust locations checked by file suffix and line/column. The
build and target source paths differ. No vtable operand was identified.

Four pairs share object text. The two margin writers in the 0x472
range call different collectors. The cap and fee pairs also change
collector addresses across copies. Compact iii and ggg have distinct
caller paths to identical optional-text collector code with matching
callee destinations. Each target range is counted once. Equal object
code does not establish distinct original types or unique source.

Each parent has an alternative compiled serializer that misses all
selected writers. The named payloads reject eight sibling symbols by
length. As a separate control, VoteGlobalAction h at 0x53b154e matches
the writer 0x5121300 shared with setMarginTableIds, but the h build
supplies a 1,490-byte collector instead of 1,647. Only the Hip3 arm
qualifies for the collector. The replay rejects every single-byte
XOR-1 change including changed destinations, each omitted field and
both one-byte extent errors.

## Reproduce

Run from the repository root with fresh output on Linux x86-64,
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU binutils 2.42,
rustc and Cargo 1.95.0. Both offline release builds use ThinLTO,
overflow checks, 16 dependency units and three final units.

```sh
d=research/work-items/RE-005-json-payloads-50cb540
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
bash research/work-items/RE-005-map-collectors-50548f0/build.sh work/ip27
python3 -B "$d/census.py" work/ip27/first work/ip27/second >work/ip27/replay
diff -u "$d/offline.log" work/ip27/replay
objdump -d -Mintel --no-show-raw-insn --start-address=0x50cb540 --stop-address=0x50cb96d artifacts/node/115/hl-node
objdump -d -Mintel --no-show-raw-insn --start-address=0x50d54a0 --stop-address=0x50d5758 artifacts/node/115/hl-node
```

Use --write to regenerate the comparison and --register for
register_census_delta with fp-action-wire and dep-vendored-crates-06,
then make catalogue. No captured or linked probe execution.

## Remaining gaps

No caller or nested helper credit. Recursive relocation and unwind
closure, original type identities, final link placement, other copies
and the component denominator remain open. No gate change. Next trace
the shared compact u and setFundingMultipliers route through 0x512fb60
and 0x50871b0 to 0x500c2d0, where this model outlines a different call.
