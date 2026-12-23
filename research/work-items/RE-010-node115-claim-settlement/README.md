# RE-010 · Central ClaimRewards settlement on Linux x86-64 node #115

Target `artifacts/node/115/hl-node`, 105,896,032 bytes, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `action-dispatch`. Base commit
`043140db1f03cf49f10d462436a5f385ad28abb3`.
The question is what persists after the central arm 5 writer succeeds.
This extends the earlier [admission packet](../RE-010-node115-dispatch-admission/)
which stopped at pending claims. It preserves that earlier negative result.

## Checked observations

The tag 0x8b wrapper at `0x2c03ed0` calls `0x2bfb830` at `0x2c041b0`.
This concrete instantiation differs from the [other dispatcher path](../RE-010-claim-rewards-path-115/)
through `0x54e3030`. The two routes share writer `0x3c17fc0`.
[sites.tsv](sites.tsv) contains linked calls, opcodes and file offsets.
[records.json](records.json) pins 16 whole FDE digests and the rebuilds.

* The writer operates on +0x7d8 and receives +0x90 and the original caller.
  It finishes before any balance updates. Failure bypasses the entire
  16-byte-stride loop. Its [existing Rust implementation](../../../src/node115-claim-rewards/lib.rs)
  preserves the supplied iteration order and can retain earlier row writes
  on a later metadata fault.
* For each returned pair, token zero supplies entry price zero. Other tokens
  use the ring or tree at +0x318. A missing price calls `0x3c49360`, using the
  width of token zero minus the size decimals of the selected token. An
  explicit zero skips the basis update. The spot credit at `0x3bfa910`
  inserts into the user-to-token side map through `0x3c003c0` and adds to
  the balance, saturating the total. A nonzero price and token enable
  `0x434f660`. On a zero basis, include the old total unless adding the
  credit overflowed. Otherwise convert the credit only. No hold is debited.
* Account valuation is independent. Token zero uses the amount divided by
  100. Other tokens use the price returned by `0x3bf61d0`. A zero price or
  refused quotient contributes zero. The call at `0x2bfbaa3` requests
  truncation. The comparison at `0x2bfbab4` exempts token 1 from the
  10^16 cap. A length of four and exact bytes `HYPE` at `0x459f10` also
  bypass the cap. The wide conversion's strict limit applies to both.
* The update at `0x2a8a8e0` uses +0x968 and key insertion at `0x26f6bd0`.
  With ecx=1 and r8=0 only the signed counter at +0x10 changes. Its
  increment is the value divided by 10,000 with signed saturation on add.
  The 96-byte row has value offset 8. The word 0x0200 at row +0x44
  initializes class byte +0x3d to 2.
* A success also constructs a single-user event. Tag
  `0x8000000000000011` selects table entry 17 at `0x7bf998` in
  `0x3fbb2a0`. This path releases the string and user vector, without a
  collector append. Success word 0x1a2 maps to wrapper byte 0x0e.

## Implementation and limits

The logical model in [rewards.rs](../../../src/action-dispatch/src/rewards.rs)
connects the writer to the existing clearinghouse `SpotBalance::apply_delta`
and the original user's class and signed counter in `checks.rs`. The
three Cargo lockfiles reflect the actual clearinghouse dependency. It
assumes consistent token metadata, unique reward keys and successful
allocations. The maps model logical contents. Effective valuation quotes
are supplied at the return boundary of `0x3bf61d0`. Pricing internals,
diagnostics, physical layout, transient event allocation, hashing for
discarded events, unwinding and rollback remain outside this projection.
The unrelated ledger views elsewhere in the node are not synchronized by
this standalone handler. No acceptance gate changes.

The [native probe](native.rs) instantiates the same [scaling code](../../../src/action-dispatch/src/rewards/scale.rs)
with the two metadata fields at +0x48 and +0x49 and token stride 0x158.
Both helpers reference `l1/src/spot_meta.rs` at 119:33 and 1206:57.
The registry assigns them to assets. They are separate from the 105
dispatch FDEs. A prior [conversion study](../exchange-token-decimal-scaling-115/)
and the exchange implementation cover the wider conversion family. The
exchange crate already depends on dispatch, so the handler uses the
independently compiled expressions above.

| Entry | Target | Length | Raw equal | Equal outside ELF fields |
| --- | --- | ---: | ---: | ---: |
| Entry notional | 0x434f660 | 297 | 283 | 281/281 |
| Account value | 0x434f790 | 369 | 349 | 349/349 |

[rebuilt.hex](rebuilt.hex) retains both complete object functions in
order. Only PC32 and GOTPCREL fields of width four with addend -4 are
masked. The nine linked operands reference the two source locations,
Option unwrap failure at `0x1680c10` and unsigned division at `0x63efec0`.
Linked bytes, panic metadata, helper bodies and the full ELF remain
separate. The 24 controls perturb calls, opcodes and masked operands.
A changed masked operand passes the byte mask and fails the destination
check. Neither runtime equivalence nor a complete module match is claimed.

## Reproduce

Python 3.14.10, Capstone 5.0.7, rustc and Cargo 1.95.0. Run at repository
root with the existing offline dependency cache. The verifier imports
the sibling admission packet's ELF readers. It builds twice from separate
directories with edition 2021, opt-level 3 and overflow checks enabled.
The target is read only as data. Tests run independently built Rust.

```sh
export PYTHONDONTWRITEBYTECODE=1
e=research/work-items/RE-010-node115-claim-settlement
python3 "$e/verify.py"
p=src/action-dispatch/Cargo.toml
cargo test --offline --locked --manifest-path "$p"
cargo test --release --offline --locked --manifest-path "$p"
cargo clippy --offline --locked --manifest-path "$p" --all-targets -- -D warnings
python3 -m unittest tests.test_action_dispatch_selector_limits_115 tests.test_re010_claim_rewards_115 tests.test_spot_clearinghouse_accounting_115 -v
cargo test --offline --locked --manifest-path src/clearinghouse/Cargo.toml --test integration
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

The logs remove the checkout prefix. An initial isolated cache run could
not locate rustdoc. Adding the installed 1.95.0 toolchain bin directory
to PATH fixed the doctest step. Both dispatch profiles then passed all 31
tests. The 77 focused Python checks, 11 clearinghouse tests and 26 exchange
tests passed. [node-parallel.log](node-parallel.log) retains the runtime
test output from the first test executable onwards. Nine passed. The
loopback reconnect test exceeded its 15-second wait and a worker reported
a missing file. [node-serial.log](node-serial.log) retains the same test
executable's digest and all ten passing tests when run from `src/hl-node`
with `--test-threads=1` and TMPDIR set to a fresh directory under
`/dev/shm`. These runs changed both concurrency and temporary storage.
They do not isolate the cause of the timeout. No test timeout was changed.


## Review fix, 2026-12-23 (assets lead), partial

Node 115 loads `l1/src/spot_meta.rs:119:33` (token lookup unwrap) and `l1/src/spot_meta.rs:1206:57` (scale unwrap) in
0x434f660 and 0x434f790. The token lookup is now `Meta::token` in `l1/src/spot_meta.rs` (a `[path]` module placed on that
line and column by padding; name provisional) and the built object reports it as #115 does. The scale unwrap is still
reported as `../../../src/action-dispatch/src/rewards/scale.rs:11:10`: it lives in that shared crate, and moving it would
change another lane. `verify.py` passes with records.json and rebuilt.hex unchanged (review-2026-12-23.log).
