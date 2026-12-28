# RE-010 #3912 · CValidatorAction and CSignerAction selectors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b60e533502b, synchronized through 8410192c0df. Static ELF reads,
instruction interpretation and offline tests of independent Rust.
No captured program ran.

## Which selectors accept binary keys?

[forms.py](forms.py) carries the same six actions through 0x38d96c0,
the compact writer 0x36c5720 and named writer 0x2bce570. The harness
also reads the compact output and checks the named bytes again. The
inputs use [earlier synthetic payloads](../RE-010-i3912-written-action-bodies/vectors.tsv)
and the nil payload of unjailSelf.

| Type | Index 0 | Index 1 | Index 2 | Buffered parent | Byte reader |
| --- | --- | --- | --- | --- | --- |
| CValidatorAction | register | changeProfile | unregister | 0x39432f0 | 0x4454de0 |
| CSignerAction | unjailSelf | jailSelf | voteJail | 0x3948b00 | 0x4682780 |

The indices select wire variants. For example the decoded validator
action in memory has register at 2, changeProfile at 0 and unregister
at 1. Each named key in bin8, bin16 or bin32 reaches the corresponding
byte reader. Fixstr, str8, str16 and str32 return the same action
without that call. Fixint, uint8 and uint64 indices also work.
The same indices in uint16, uint32 or any signed width return 0xc0.

[forms.tsv](forms.tsv) gives the replacement key bytes, status, canonical
named map and canonical selector-prefixed body of the underlying action.
The last two columns are test inputs even for refusals, which emit no
bytes. Each row applies to both inputs, including the identical unit
forms. [forms.log](forms.log) shows cumulative totals of 120 accepted
and 168 refused. Controls include index 3, an index with bit 32 set,
a binary value containing the ordinal, short and extended names and
booleans.

The [Rust body adapter](../../../src/action-wire/src/user/body.rs) now
normalizes just the variant key before the typed payload check. The
strict named parser still rejects alternate representations. Outer
header aliases, payload aliases and other action types are outside this
comparison. [offline.log](offline.log) preserves the first failure
on a bin8 register key and the final action-wire test results.

## Which compiled readers belong to the actions?

[verify.py](verify.py) checks the [round three R1 probable decisions](../RE-001-node115-ownership-rules/answers-round-3.tsv)
on eight validator and five signer FDEs. This agrees with the
[staking decisions](../RE-001-node115-staking-binary-inventory/decisions.tsv).
It verifies every string and length at the six tables, and follows
the ten buffered callers to the corresponding byte readers.
[selectors.log](selectors.log) lists reader, type, input kind, table,
error target, buffered caller where applicable, bytes, fields and
trial count. The three short visit_str readers are checked directly.

The 847 selector trials cover every legal name, the opposite family,
all prefixes and one mutation per byte. On the failure paths we model
the borrowed ASCII case of from_utf8_lossy and intercept unknown_variant
to check its input, table pointer and count. Error formatting, allocator
behavior and unwinding at runtime are outside these trials.

All 4,603 bytes agree after recomputing 66 four-byte PC-relative fields
from the decoded targets and original object addends. Every individual
field change breaks equality. This uses #115 destinations. The
[byte](../RE-008-alt-serde-bytes/) and [string](../RE-008-alt-selector-tables/)
builds provide the prior unlinked and placed bodies. All 13 have equal
unwind records in the existing comparison. Moving these windows from
staking adds no code matches to the node. The buffered parents, error
helpers and final link receive no credit here. No gate changes.

## Replay

~~~sh
p=research/work-items/RE-010-i3912-validator-signer-selectors-115
python3 -B "$p/verify.py" | diff - "$p/selectors.log"
python3 -B "$p/forms.py" | diff - "$p/forms.log"
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline -j2
python3 -B research/work-items/RE-010-node115-action-wire-binary-inventory/inventory.py --check
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
