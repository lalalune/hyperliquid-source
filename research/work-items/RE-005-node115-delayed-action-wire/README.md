# RE-005 · Node #115 delayed action envelopes

The target is Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This work on `action-wire` is based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
The implementation is in `src/action-wire/src/rmp_signable.rs`,
`src/action-wire/src/user/msgpack.rs` and `src/action-wire/src/user/named.rs`.
The tests are in `src/action-wire/tests/{delayed_wire,integration}.rs`.

## What is inside one delayed record?

The [earlier packet](../RE-010-node115-action-wire-closure/README.md)
identified the nearby ActionDelayer and DelayedAction schema texts.
Following direct calls to 0x2bce570 identifies 0x27559fb inside
0x2755900. This writer emits six fields. The other writer at 0x2755c50
uses an inline buffer and calls the second serializer at 0x2bcbbf0.
The keys, offsets and observed wire order give this layout.

| Order | Wire key | Native input | Emitted value |
| --- | --- | --- | --- |
| 1 | user | +0x110 | 20-byte address in fixed-width lowercase prefixed hex |
| 2 | action | +0x10 | Complete nested action |
| 3 | id | +0x100, +0x108 | height then tx_index, both unsigned |
| 4 | is_frontend | +0x124 | Boolean |
| 5 | expires_after | discriminant at +0, value at +8 | Unsigned integer when present, otherwise nil |
| 6 | broadcaster | variant at +0x125, data at +0x126 | Single-entry map |

The field positions come from 0x275599b, 0x27559ef, 0x2755a0b,
0x2755b09, 0x2755b6b and 0x2755c11 respectively. The observed id keys
point at 0x5f668f and 0x459c78. The broadcaster key is at 0x5f6ec5.
The helper at 0x282f570 tail-calls 0x22ec540. Selector 1 gives
`Broadcaster` and a 20-byte address, through 0x2277b70. Selector 0
gives `Evm` and 32 bytes, through 0x298c640. Its binary path uses bin8
and its human-readable path uses a 66-byte string. The map wrapper
remains present in array mode. The id follows the parent struct mode.
There is no delay scale in the emitted fields.

## Evidence and limits

[verify.py](verify.py) imports the [named action setup](../RE-005-node115-action-named-wire/probes.py)
and the earlier [offline instruction model](../RE-005-node115-action-signing/verify.py).
It checks the input digest, obtains the FDE extents, models each writer
with a preallocated buffer, checks the success tag and requires equal
bytes. It separately serializes the nested action. The model uses the
same synthetic native fields and scalar feature cache as the signing
probes. No captured binary runs.

[records.tsv](records.tsv) keeps all 396 complete outputs together with
the standalone child bytes. The low five bits of flags are map mode,
human-readable mode, frontend, expiry present and address broadcaster
respectively. Noop covers the full 32 combinations. The other 91 indices
each cover all four serializer settings. The two writers produced identical
bytes in 792 calls. The integer samples straddle fixint, u8, u16 and u32
boundaries and include u64::MAX. Present zero is distinct from nil.

The Rust record replaces the previous placeholder with the observed
fields. The reader checks the parent, nested id, broadcaster, lengths and
scalar encodings. It frames the action, resolves its type and preserves
the nested bytes. Unit actions and some enum payloads remain maps inside
arrays. The caller must supply an action in the intended serialization
mode. Execution eligibility and field semantics for arbitrary nested
payloads remain open. The tests reject 93,688 proper prefixes, incorrect
counts, trailing input, wrong field names, short EVM data, nonminimal
integers and mismatched EVM representations. These are local controls.
The node's input error paths, allocation failure, scheduling state and
linked byte identity remain outside this comparison.

## Reproduction

Run from the repository root. The default check compares the entire TSV.
Use `--write` only to regenerate it. [validation.txt](validation.txt)
retains the results, commands and versions.

```sh
python3 -B research/work-items/RE-005-node115-delayed-action-wire/verify.py
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
