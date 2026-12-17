# RE-010 · Two paths to the central router

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-dispatch`. Which actions reach 0x2bda7c0, which key
is used and what changes on an expired action or an early reply?

[The direct call census](../action-dispatch-callsite-graph-115/README.md)
established five calls. [The keyed-result packet](../RE-017-abci-keyed-result-115/README.md)
identified the penalty branch of the second caller. This work implements
the normal-return caller logic for four sites in
[`callers.rs`](../../../src/action-dispatch/src/callers.rs) and checks
it against the two complete caller FDEs with explicit call boundaries.
[Tests](../../../src/action-dispatch/tests/callers.rs) consume traces from
the authenticated instruction bytes. All addresses are linked ELF VAs.

## Observations

| Function | Input and decision | Result |
| --- | --- | --- |
| 0x27048a0..0x2704e4f | 0x148-byte input stride. The iterator advances at 0x2704a66 and copies 240 bytes from row +0x10. The low bit at +0 selects comparison of deadline +8 with clamped block milliseconds. 0x2704b24 accepts equality. | A strictly older deadline skips both router calls. Otherwise row +0x125 equal to one takes 0x2704c0c. The other branch calls at 0x2704c54. |
| 0x2c69220..0x2c69793 | Indexed alias lookup only. The request to 0x3becda0 carries two words, 64 bytes from exchange +0x3858, action and exchange pointers, original and selected 20-byte keys, one flag and a 33-byte field. | Preflight tags 0..14 return the reply directly. Tag 16 copies 112 error bytes under outer tag 15. Only preflight tag 15 calls the router, with the original key. |

The context byte at preflight input +0x89 selects an immediate tag 15
at 0x3bece08..0x3bece0f when its low bit is set. The wrapper still
performs alias lookup first. The Rust view models valid context
discriminants 0 and 1 as absent and present. With a present context,
0x2c69574 and 0x2704c0c leave the counter and active byte alone. The
other sites saturating-increment +0x50, set +0x78, call and clear +0x78
even on a returned error. They clear an initially set byte as well.

The stream passes +0x124 to both converters. Tag 15 selects 0x25f77a0
and the drop at 0x2704da1. Other tags select 0x36aec00. After conversion
the stream saturating-increments the optional count at +0/+8, starting
at one if absent. It writes the action, converted result, original user
and metadata to the current output slot and advances by 0x168. Empty
input preserves the output length. The other caller leaves the optional
count to its parent, as in 0x2c70fe0 after 0x2c71076.

The direct expiry path and the wrapper's **preflight** error 0xd0 call
0x36c5a80 through 0x64e4f20. Both saturate the multiplication by four
before the addition. The hash, probe and entry routine operate on the
original user even on an alias hit. Each 96-byte row has the key at +0x48,
weight at +0x10 and 12 copied clock bytes at +0x38. An existing weight
of 55 and action weight 3 give 67. Two expired rows of weight 3 on an
empty table give 24. A router-returned error 0xd0 receives no extra
charge here. These increments are local to these two FDEs. The separate
replay-admission total in `action-wire` applies at other addresses.

## Independent validation and limits

The static verifier decodes from the FDE starts with the existing x86-64
interpreter. It binds the direct calls and relocation slots, then uses
synthetic memory for the stack, input, output, aliases and usage table.
The trace follows the weight dispatcher, nested weights, both user hashes,
both probes and entry insertion or reuse with spare capacity. The Rust
projection uses the existing action-wire weights, block clock and expiry
type, the indexed alias lookup, and a logical map. No native pointer is
dereferenced in Rust.

The router and conversion hooks record inputs and supply controlled
replies. The context-present preflight runs through its native short
return. For absent context a hook verifies the call arguments and supplies
the 17 result alternatives. The memcpy import copies detached bytes.
Drop hooks only check consumption or return. Names for context and
settings are inferred. The two words and other metadata retain their
observed values without claims about their domain meaning.

The trace covers all 92 canonical tags on both expiry paths, saturation
before and during addition, pre-epoch clocks, millisecond truncation,
alias hits and misses, prefix preservation, repeated keys, sequence
and dispatch overflow and early replies. Cases with synthetic maximum
counts test the arithmetic on the fields read. They do not allocate
vectors of that length. Nineteen single-bit instruction changes are
rejected. The Rust tests also reject missing or short inner records
and invalid alias storage.

The verifier does not cover arbitrary preflight bodies, the producer,
map growth, unwind behavior, actual reply formatting or effects inside
the router. The remaining direct site at 0x2c719c3 belongs to end-block
processing. Caller byte identity remains open. There is no normalization
or byte credit from the semantic comparison. A separate compiled comparison
must account for map helpers, conversions, cleanup paths and layout.

## Evidence

Change types: non-ui

Test results: Linux x86-64 worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`, rustc 1.95.0, Python 3.14.10 and Capstone 5.0.7. Before this change the two entry points had no caller implementation in action-dispatch. Strict Clippy passed. Each profile passed 230 tests, including 446 trace comparisons. The two replay tests, three end-block tests and seven Python tests passed. These are targeted results.

Proof of change: [Raw instruction anchors and controls](records.json), [detached input and output pairs](cases.jsonl), [source hashes](inputs.sha256) and [verifier](verify.py) bind the new Rust callers to the native paths.

Runtime logs: [Offline log](offline.log) retains commands, versions, 226,652 interpreter steps, 1,181 distinct instruction addresses, test names and results. Cargo dependency warnings are omitted. The captured node and visor were never launched.

## Replay

```sh
e=research/work-items/RE-010-node115-router-callers
sha256sum -c "$e/inputs.sha256"
python3 -B "$e/verify.py"
python3 -B -m unittest -v tests.test_action_dispatch_closure_115 tests.test_action_dispatch_callsite_graph_115
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --manifest-path src/action-wire/Cargo.toml --test replay
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test end_block
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
