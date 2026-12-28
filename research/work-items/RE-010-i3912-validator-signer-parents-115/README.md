# RE-010 #3912 · Validator and signer variant dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2c8b830a383. Static analysis and offline Rust probes only.

## Which dispatchers use the action selectors?

The [round three review](../RE-001-node115-ownership-rules/answers-round-3.tsv)
proposed 14 action-wire moves under R1 (probable). The enum tables in
these functions carry the complete ordered variants. CValidatorAction uses
register, changeProfile, unregister. CSignerAction uses unjailSelf,
jailSelf, voteJail. The ten buffered functions each reference the table
twice and call the corresponding [byte selector](../RE-010-i3912-validator-signer-selectors-115/)
at two distinct offsets. All 20 calls agree on the selector's fixed code,
extent and unwind. The [log](offline.log) gives the selector addresses.

| Probe | #115 functions | Bytes |
| --- | --- | ---: |
| Buffered validator | 0x1fa72a0, 0x1fade30, 0x3942f90, 0x39432f0, 0x5682300 | 4,678 |
| Buffered signer | 0x1fa4d70, 0x1fa9470, 0x3946e90, 0x3948b00, 0x567fee0 | 4,490 |
| Validator JSON VariantAccess | 0x1decec0, 0x3f7ef90 | 946 |
| Validator JSON UnitVariantAccess | 0x1e21310, 0x3fb7e90 | 730 |

## Comparison

[build.sh](build.sh) stages the second census probe with serde_json
1.0.152. The original 1.0.154 probe gave read.rs line 597. The node and
1.0.152 give line 570, column 9. Both probes use serde 1.0.229 and
Rust 1.95.0 ThinLTO with overflow checks and source path remapping.
The probe enums reproduce the selector sets. Their payload types are
outside this comparison.

[verify.py](verify.py) checks the original census hashes and relocation
layouts, then compares the rebuilt references, ordered tables, 150 jump
slots, 32 method references and unwind records with the ELF. The 9,172
fixed bytes and 418 four-byte PC-relative fields reproduce all 10,844
bytes after placement at the observed destinations. Positive addends
address suffixes of the same variant strings. Every single-field addend
change and each first-two-name exchange fails. The two VariantAccess
functions already matched under Foundation. The other twelve had open
fields. All predecessor windows remain under prior_candidate.

Both StrRead and SliceRead give the same four JSON bodies. The second
log section repeats those four comparisons without adding credit. Of
206 function operands in the first section, 168 agree on extent, fixed
code and unwind. Eight reference parse_str or peek_error bodies of a
different length. The remaining 30 are allocator and unwind references.
The specific JSON input type, complete helper bodies, independent link
layout and program identity remain open. No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-010-i3912-validator-signer-parents-115
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
bash "$p/build.sh" work/validator-parents
python3 -B "$p/verify.py" work/validator-parents
```

The build uses a fresh directory with cached Cargo dependencies. The
replay compares both builds after the same build-local symbol and CIE
distance normalization as the [four readers](../RE-010-i3912-four-action-readers-115/).
The placed code and unwind comparisons use no masks.
