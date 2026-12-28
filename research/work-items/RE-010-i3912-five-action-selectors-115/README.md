# RE-010 #3912 · Five nested action enum readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8631a4cd442. Offline Rust probes and static ELF analysis only.

## Which readers select the action variants?

The [third ownership review](../RE-001-node115-ownership-rules/answers-round-3.tsv)
proposed 29 moves from vendored crates under R1, probable. The
[replay](verify.py) checks each action reader's direct call, the address
and extent of the ordered name array, and every compiler reference to
that array. The [log](offline.log) gives selector, caller, byte length,
field count and helper comparisons for each copy.

| Action input | Ordered names | Buffered | JSON | Bytes |
| --- | --- | ---: | ---: | ---: |
| [Template role](../../../src/node115-alt-trading-action-deserialize/src/outcome.rs) | standaloneOutcome, question, questionOutcome | 5 | 4 | 6,736 |
| [FinalizeEvmContractInput](../../../src/node115-alt-trading-action-deserialize/src/deploy.rs) | create, firstStorageSlot, customStorageSlot | 5 | 0 | 5,225 |
| [SetUsdcRouting](../../../src/node115-alt-trading-action-deserialize/src/vote_global.rs) | b, c | 5 | 0 | 4,291 |
| [SendToEvmWithDataAction address encoding](../../../src/node115-alt-trading-action-deserialize/src/types.rs) | hex, base58 | 5 | 0 | 4,240 |
| [TrailingStopOrderAction retracement](../../../src/node115-alt-trading-action-deserialize/src/types.rs) | pct, px | 5 | 0 | 4,075 |

The 873-byte and 728-byte retracement probes each have three compiler
candidates with the same instruction hash. Only one has pct at the
first key reference. The others have vip or Pct. A second ambiguity
concerns identical ordered names. The JSON routing copies at 0x1e215b0,
0x3f7acf0 and 0x3fbb040 have equal bodies in Bridge2. The R7 conflict
stays open and these three functions receive no credit here.

Of 25 buffered bodies, 23 each call one visit_bytes destination twice.
The 974-byte routing selectors at 0x1fa2890 and 0x39426c0 refer to the
ordered array four times and have no separate visit_bytes call.
The JSON probes cover the two VariantAccess and two UnitVariantAccess
template role selectors. StrRead and SliceRead produce the same bytes.
The last four comparisons repeat the JSON bodies without adding credit.

## Placement and limits

[build.sh](build.sh) builds the buffered census and w2_e1 with Rust
1.95.0 ThinLTO, serde 1.0.229, serde_json 1.0.152 and remapped paths.
The extractor reuses the [validator and signer probe](../RE-010-i3912-validator-signer-parents-115/)
with an ordered table filter. Two fresh builds must reproduce the archive
after the same build-local symbol and CIE distance normalization.
The validator checks the earlier instruction hashes and relocation
layouts. Every placed body and unwind comparison is unmasked.

20,855 fixed bytes and 928 four-byte fields reproduce all 24,567 bytes
at the observed destinations. Checks include 375 jump slots, 77 method
references and 78 suffix references. All 928 single-addend changes
and 29 first-two-key exchanges fail. Of 494 function operands, 403 match
on extent, fixed code and unwind, 83 name allocator and unwind routines
and eight reach parse_str or peek_error helpers of different lengths.
The reader type, full helper identity and independent link layout remain
open. The prior candidates stay in the registry. No gate changes.

## Replay from the repository root

~~~sh
p=research/work-items/RE-010-i3912-five-action-selectors-115
python3 -B "$p/verify.py" | diff - "$p/offline.log"
d=$(mktemp -d work/five-selectors.XXXXXXXX)
bash "$p/build.sh" "$d/one"
bash "$p/build.sh" "$d/two"
python3 -B "$p/verify.py" "$d/one" "$d/two" | diff - "$p/offline.log"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
~~~
