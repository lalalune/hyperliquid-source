# RE-005 · Typed user actions in both MessagePack struct modes

The component is `action-wire`. The target is Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The working tree is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Implementation and checks are in `src/action-wire/src/user/named.rs`,
`src/action-wire/src/user/named/multi_sig.rs` and `src/action-wire/tests/signing.rs`.

## Do the four serializer settings preserve the typed signing fields?

The [earlier named corpus](../RE-005-node115-action-named-wire/README.md)
tested the signing representation with the named flag set and the human
flag clear. This probe varies both flags independently on the same input
and stresses minimal integers. [probes.py](probes.py) reuses the
[offline instruction model](../RE-005-node115-action-signing/verify.py)
and its documented synthetic records, feature cache, memory bounds and
Keccak model. It reads the #115 variant crosswalk, the 20 indirect arms,
the 40 wrapper layouts and the actual instructions reached from
0x2bce570. No captured binary runs.

[forms.tsv](forms.tsv) contains 100 records. Each row retains the four
complete wire values followed by both complete wrapper outputs. Each
action uses the five cases below. The nonce field is named time for
SpotSend, UsdSend and Withdraw.

| Case | Signature chain ID | Nonce or time |
| --- | ---: | ---: |
| 0 | 0 | 127 |
| 1 | 15 | 128 |
| 2 | 16 | 256 |
| 3 | 256 | 65536 |
| 4 | 2^256 − 1 | 2^64 − 1 |

The serializer byte at +0xb switches the first byte between fixarray
and fixmap. In both modes the first value is the action name. Arrays
omit field keys. The flag at +0xa changes only the data field of
SendToEvmWithData in these cases. Both empty and nonempty data change
from bin to a lowercase string beginning with 0x. The 400 calls yield
210 distinct byte strings. The signature chain ID uses minimal hexadecimal
digits on the wire and little-endian order in the native input.

## Interpretation and limits

The Rust readers invert those serializer outputs. They borrow the payload,
use caller-provided space for decoded hex data, require one complete value
and check canonical encoding against the same mode. The typed reader keeps
array and human-readable inputs separate from the named binary path used
for L1 signing. Each decoded record must produce the two digests from
the native wrappers. Changing struct mode never changes those digests.

The tests reject all 46,620 proper prefixes across the 400 calls, wrong
counts and trailing values. They also exercise insufficient scratch,
odd-length and invalid digits, nonminimal bin widths, non-user types,
and the 14 [data length cases](../RE-005-node115-action-signing/lengths.tsv).
These are rejection rules for the Rust reader. The probe establishes
emitted representations, leaving the node's acceptance of other spellings,
field order and malformed input unresolved. Ordinary L1 body decoding,
linked call targets and byte identity remain separate tasks.

## Reproduction

Run from the repository root. The Python check compares the entire retained
table. Pass `--write` only to regenerate it. [validation.txt](validation.txt)
retains the offline results and versions.

```sh
python3 -B research/work-items/RE-005-node115-action-user-wire/probes.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
