# RE-010 · Schedule, SystemBole and EVM handlers

Component `action-dispatch`. Static analysis of Linux x86-64 node #115
at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked VAs. These are whole FDEs reached from the
[three dispatch switches](../RE-010-node115-dispatch-switches/arms.tsv).

| Index | Action | Central | Direct | Timed |
|---|---|---|---|---|
| 18 | ScheduleCancel | 0x2c06530 | 0x283c900 | 0x532fd80 |
| 56 | SystemBole | 0x2c0ba40 | 0x29491d0 | 0x543a8a0 |
| 58 | DeployerSendToEvmForFrozenUser | 0x2c19a40 | 0x285f290 | 0x534bb70 |
| 65 | EvmUserModify | 0x2c1d590 | 0x283c890 | 0x532fbf0 |
| 67 | FinalizeEvmContract | 0x2c068b0 | 0x285e210 | 0x50a5c20 |

## Observations

The central forms run both checks on the effective key and an empty
selection. Only 18 skips the prior-key rejection and passes 1 to check
two. After admission all five use the original key. Direct and timed
forms start inside that boundary. The latter use a different set of
linked callees, verified separately. The following offsets are from
the payload, eight bytes after the tag.

- **18** passes the two words in rcx and r8 to 0x2c2cb40. A present
  timestamp at or above 0x0ccc_cccc_cccc_cccc produces 0x154 and
  a store of 1 at result +0x18. The input value is ignored when absent.
- **56** checks the token at +16 against exchange +0xb8 first.
  Invalid indices yield 0xfa. At 0x2c0bd63 the kind comes from +24.
  A zero first word omits the amount. When present, the word at +8
  must be below the same limit and nonzero, with errors 0x154 and
  0x172 respectively. The overflow path stores the amount, unlike 18.
  From 0x2c0bf2a the wrapper builds an optional amount, token and one
  byte of kind. The callee at 0x2c74e40 reads those fields in reverse
  order. Undefined bytes of the absent amount have no assigned meaning.
- **58** bounds the first word and passes it in r8 along with a pointer
  to payload +8 in rcx. 0x2c58320 saves that pointer, then reads 16
  bytes and four more at +16. The error path writes 0xfa and copies
  the index to result +0x18.
- **65** rejects disabled exchange +0x42ad with 0x92 even for value 2.
  Otherwise byte 2 skips entry acquisition. Other low bytes are stored
  at +0x1c of the row obtained via 0x2db5da0 and 0x2424400 for the
  original key at exchange +0x3ff8.
- **67** rejects mode 3 at exchange +0xb9a with 0x91 if +0x37d9 is
  clear. Only then does it check the token at payload +16. Here 0xfa
  has no additional index store. 0x2c544f0 receives the token in rcx
  and a pointer to the first two words in r8. The reads at 0x2c546e6
  and 0x2c54860 establish the extent of the forwarded prefix.

The [display entries](../action-wire-error-display-115/arms.tsv) for
0x91, 0x92, 0xfa, 0x154 and 0x172 have no formatting arguments. The
0xfa word in the production error remains common across these paths.
No conclusion about a public error field follows from the extra store in 58.

## Reconstruction and limits

`src/action-dispatch/src/selection.rs` now hands the continuation the
converted arguments for 56, 58 and 67. The raw arguments remain available
through `call.action.arguments()`. Existing local paths handle 18 and 65.
The crate tests use different original and effective addresses and exercise
the exact read boundaries, prior checks, overflow, absent data, chain
gates and non-creation of a row for value 2. Malformed slices and arbitrary
high bytes test this boundary only. Wire acceptance is outside the experiment.

`main.rs` is a separate MIT comparison harness using the admission
prefix from the user-abstraction packet and the locked Rust dependencies
of the dispatch logic harness. The function names and Rust projections
are inferred. Opaque calls retain the argument and result shapes.
`MaybeUninit` represents unspecified output bytes. No unsafe access is
used. The map helpers, exchange internals, direct and timed callees,
and the shared admission helpers receive no body credit from call bindings.

All 15 FUNC and FDE sizes agree. Each of the 81 four-byte relocation
fields (PC32, PLT32 or GOTPCREL with addend −4) has a checked position,
operand kind, symbol and linked destination. There are no additional
byte masks. Eleven bodies qualify, with 4,370/4,552 raw and 4,352/4,352
non-relocation bytes equal. The other four remain unregistered.

- The three SystemBole rebuilds reserve 16 extra stack bytes and reverse
  the two disjoint zero stores in the error header. Each has 13 different
  non-relocation bytes. The verifier checks both frame adjustments and
  both stores independently.
- The central EvmUserModify rebuild has six differing bytes at +0x1a7
  through +0x1ae. The condition is inverted with the outgoing jumps
  exchanged. The zero and nonzero successors remain +0x270 and +0x1b5.
  The verifier checks both endpoints and the following alignment.

## Evidence

Change types: non-ui

Test results: Linux x86-64 working tree based on
`043140db1f03cf49f10d462436a5f385ad28abb3`. Two offline builds of the
comparison harness, five Python tests, 68 release tests and Clippy passed.
The vendored secp256k1 crate emitted seven existing cfg warnings. The
repository-wide suite has separate failures outside this packet.
No captured binary was executed.

Proof of change: [Target, object, operand and difference records](records.json)
and [raw rebuild](rebuilt.hex). The tests mutate every linked operand,
substitute direct symbols for timed ones, and corrupt the guards, branch,
frame or padding stores. The five new Rust tests in
`src/action-dispatch/tests/evm_handlers.rs` cover the continuation and
local state effects.

Runtime logs: [RE-010 offline comparison and test output](validation.txt).
Run from the repository root with the locked dependencies cached.

```sh
p=research/work-items/RE-010-node115-evm-handlers
python3 "$p/verify.py" --rebuild
python3 -m unittest -v tests.test_action_dispatch_evm_handlers_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
