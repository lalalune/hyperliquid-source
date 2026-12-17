# RE-005: executed-byte oracle for the finalized-withdrawal ledger event (0x2c02dd0, 0x54f2b10, 0x54f2840)

- Component ID: bridge, withdrawals (#3917). This packet validates
  `vote_eth_finalized_withdrawal` in `src/bridge/src/finalized_withdrawal.rs`
  (from `finalized-withdrawal-ledger-event`, commit `fd982e10f`) against the
  interpreted target bytes. Until now the model's tests were grounded only in
  static evidence.
- Target release and full SHA-256: Linux x86-64 node #115, 105896032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: repository base `e0d16d8f0` (see
  `offline.log`). There is no upstream source. The test is independently
  authored.
- Claim status: the oracle rows are observations of the target instructions,
  interpreted by `tools/x86_115.py` under the stubs listed below. The stub
  contracts are assumptions. Joining the unwrap message and the Display text
  with ": " is inference: it is the std `unwrap_failed` format, and the
  sibling packet traced Debug `0x46ef6d0` to Display `0x46ef710`.
- Scope included and excluded: included are all three instantiations of the
  action body, over 28 scenarios each, and a second pass that runs the real
  error drop `0x44e0810` and the real discard sink `0x3fbb2a0`. The Display
  arm `0x46ef710` is also interpreted for every error value passed to
  `unwrap_failed`. Excluded are the internals of the state step `0x44d7b10`
  (stubbed), the recording sink `0x51fb310` (stubbed, because the vaults lane
  decodes it), the recorder `0x51ca4e0`, unwinding, and delta bytes 32..0xb0,
  which these functions never write.

## Harness (assumptions, stated once)

- Exchange: a heap block. The 12 time bytes are at +0x60. The clearinghouse
  vector pointer and length are at +0x7c8/+0x7d0 (+0x1338/+0x1340 in
  `0x54f2840`). An empty vector uses the dangling pointer 0x10, so any read
  through it halts the interpreter. Each 0x510-byte Clearinghouse holds its
  fee at +0x4c0 and a different value at +0x4b8.
- RCX: the 88-byte payload. It holds the value, nonce `0x0102030405060708`
  at +0x20, the usd at +0x28, the user at +0x30 and the destination at +0x44.
  RDX: a 20-byte copy. RDI: a 112-byte result buffer filled with 0xa5, which
  marks bytes that were never written.
- Slot `0x64e7a68` (state step `0x44d7b10`): a stub. It checks RSI = Exchange
  +0xba0 (+0x1710), RDX = payload, RCX = the 20-byte copy, R8 = Exchange
  +0x3f08 (+0x4a78), R9 pointing at the 12 time bytes and RDI on the stack.
  It then writes the scenario's 112-byte image: word, flag, hash `c0..df` at
  bytes 3..35, and filler.
- Slots `0x64df480` (alloc), `0x64df490` (allocation error), `0x64df4a0`
  (dealloc), `0x64df508` (GLOB_DAT memcpy) and `0x64df6a0` (`unwrap_failed`)
  are stubs. The sink slots `0x64e6ad0` (`0x3fbb2a0`) and `0x64ebc18`
  (`0x51fb310`) are recording stubs in the first pass.

## Evidence (observations)

`verify.py` checks the FDE extents (`0x2c02dd0..0x2c03083` with 138
instructions, `0x54f2b10..0x54f2dc3` with 138, `0x54f2840..0x54f2b09` with
137, plus `0x44e0810`, `0x3fbb2a0` and `0x46ef710`). It also checks 7
RELATIVE slots, the memcpy GLOB_DAT relocation (symbol 7) and the unwrap
vtable (drop `0x44e0810`, size 0x70, align 0x10, fmt `0x46ef6d0`). It then
derives `oracle.tsv`, which has 84 rows. All three instantiations give the
same result bytes, sink arguments, panic and state-step call on every
scenario. All 72 state-step calls received the expected arguments.

| Scenarios (per instantiation) | Native result |
|---|---|
| usd `0x0ccccccccccccccc`, `+1`, `u64::MAX`, and the bound with no clearinghouse (4) | No call at all. Word 0x154 at +0 and the usd at +8. Bytes 2..8 and 16..112 are not written. |
| words 0x94, 0x9b, 0x156, 0x1a3, 0x0a2, 0x2a2, 0xffff with flag 1 and no clearinghouse (7) | All 112 image bytes are forwarded. The vector is not read and the sink is not called. |
| flags 0, 2, 0x81, 0xff with word 0x1a2 and no clearinghouse (4) | Only the word 0x1a2 is written. The vector is not read and the sink is not called. |
| words 0x94, 0x156, 0x1a3 with flag 0 or 2, and 0x94 with flag 0 and a clearinghouse (4) | All 112 image bytes are forwarded, as with flag 1: the word test `cmp ecx, 0x1a2` at `0x2c02e5c` (`jne 0x2c02fa9`) runs before the flag test `cmp al, 1` at `0x2c02e68`. The vector is not read and the sink is not called. |
| decisions (7) | The order is step, drop(0x156), alloc(0x14), memcpy(0xb0), sink. `0x54f2840` has no memcpy because it builds the delta in place. Only the word 0x1a2 is written. |
| decision with an empty vector (1) | `unwrap_failed` gets message `0x7d3212` (43 bytes), error word 0x156, vtable `0x648c5f8` and `l1/src/dex_registry/clearinghouses.rs:11:29`. The interpreted Display arm writes "Invalid perp DEX" through formatter vtable +0x18. |
| allocation failure (1) | Slot `0x64df490` is called with align 1 and size 20, after the drop and before the memcpy. |

On every decision the sink receives these arguments:
- users: input +0x30..+0x44, with len 1 and cap 1
- time: the Exchange +0x60 bytes
- hash: image bytes 3..35, not the input value
- a delta prefix of `0x8000000000000000`, `usd / 1e6`, the nonce and
  `fee[0] / 1e6`

Only perp DEX 0 is read: the `decide` row has fees 1e6 and 7e6, and its fee
lane is 1.0. The executed bits equal the independent Python values in
`tests/finalized_withdrawal.rs`:
- usd 5: `0x3ed4f8b588e368f1`
- `0x0ccccccccccccccb`: `0x426ad7f29abcaf49`
- fee `u64::MAX`: `0x42b0c6f7a0b5ed8d`
- fee 2^63+1: `0x42a0c6f7a0b5ed8d`
- fee 2^53+3: `0x4200c6f7a0b5ed8f`

Second pass. The real `0x44e0810` and the real `0x3fbb2a0` run instead of
stubs. All 84 rows keep identical result bytes, panic and heap. The only
release is dealloc(users, 0x14, edx 0) through slot `0x64df4a0`, in the 14
decision rows of `0x2c02dd0` and `0x54f2b10`. Executed bytes therefore
confirm `DiscardLedger` and the no-op drop of the eager 0x156 error.

Byte controls (each patches `0x2c02dd0` and must change the oracle):

| Control | Patch | Rows changed |
|---|---|---|
| gate `jae` to `ja` | `0x2c02df8` 0x83 to 0x87 | 2 |
| gate `jae` to `jge` | `0x2c02df8` 0x83 to 0x8d | 1 |
| ok word 0x1a3 | `0x2c02e5e` 0xa2 to 0xa3 | 15 |
| word `jne` to `je` | `0x2c02e63` 0x85 to 0x84 | 24 |
| flag compared with 2 | `0x2c02e69` 0x01 to 0x02 | 10 |
| clearinghouse `je` to `jne` | `0x2c02e79` 0x84 to 0x85 | 9 |
| nonce from +0x28 | `0x2c02e81` 0x20 to 0x28 | 7 |
| fee from +0x4b8 | `0x2c02eb5` 0xc0 to 0xb8 | 7 |
| users from +0x44 | `0x2c02f37` 0x30 to 0x44 | 7 |
| hash from byte 2 | `0x2c02e4c` 0x53 to 0x52 | 18 |
| delta tag 0 | `0x2c02f04` 0x80 to 0x00 | 7 |
| users length 2 | `0x2c02f4e` 0x01 to 0x02 | 7 |
| usd divisor at `0x4599a8` | `0x2c02e8e` 0x0e to 0x16 | 6 |

## Reproduce

From the repository root. This needs Python 3 (standard library only, plus
`tools/x86_115.py`) and Rust 1.95.0. The node binary is read as bytes and
never executed.

~~~sh
python3 research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-emulation/verify.py
cargo test --offline --locked --manifest-path src/bridge/Cargo.toml --test finalized_withdrawal_emulated
cargo test --offline --locked --release --manifest-path src/bridge/Cargo.toml --test finalized_withdrawal_emulated
python3 research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-emulation/rust_mutants.py
(cd research/work-items/RE-005-node115-bridge-request-mutation/finalized-withdrawal-emulation && sha256sum -c MANIFEST.sha256)
~~~

Pass `--write` to `verify.py` to regenerate `oracle.tsv` and `records.json`.

## Evidence

- Change types: non-ui
- Test results: `verify.py` PASS, with 13/13 byte controls. The oracle test
  passes in debug and release. 15/15 Rust mutants are killed by the oracle
  test alone. See `offline.log`.
- Proof of change: adds this packet and
  `src/bridge/tests/finalized_withdrawal_emulated.rs`. The model is
  unchanged.
- Runtime logs: static interpretation and offline Rust tests only. No
  captured execution, networking, keys or datasets.

## Implementation and comparison

`src/bridge/tests/finalized_withdrawal_emulated.rs` includes `oracle.tsv`.
For each row it runs `vote_eth_finalized_withdrawal` on the same payload,
fees, time and image, with a recording sink. It then renders the outcome in
the oracle's columns:
- Ok writes only the word 0x1a2.
- `AmountOutOfRange` writes the word 0x154 and the usd at +8.
- `Forwarded` writes the whole image.

The sink arguments become `users`/`len`/`cap`/`time`/`hash` plus
`image_prefix()`. A caught panic must equal the executed message, ": " and
the executed Display text.

Results:
- 81/81 comparable rows are equal across the three instantiations.
- The 3 allocation-failure rows are outside the model and are skipped by
  name.
- A harness test shows that 7 single-field changes of one row are all
  detected.
- `rust_mutants.py` applies the 13 mutants of the sibling packet to the model,
  plus two that reorder the word and flag tests, and runs only this test.
  All 15 are killed.

## Correction (review finding on 88cc91ec3)

Two reviewers found that the first version of this packet did not pin the
order of the word test and the flag test. Every error-word row used flag 1,
and every flag row used word 0x1a2. Two model mutants agree with the native
code on such a grid: testing the flag before the word, and forwarding an
error only when byte 2 is 1. Both make `record_decision` return `Ok(())`
for an error word with byte 2 other than 1. The native code instead takes
`jne 0x2c02fa9` at `0x2c02e62` before it reads byte 2 at `0x2c02e68`.
`offline.log` reproduces the gap on the old 72-row grid: with either
mutant, `finalized_withdrawal_emulated` still passes (2 passed). Only the
composed static test `composed_with_the_vote_model_only_the_deciding_vote_records`
fails. The four scenarios `word_0x94_flag_0`, `word_0x156_flag_2`,
`word_0x1a3_flag_0` and `word_0x94_flag_0_house` add 12 rows. In all three
instantiations those rows forward the whole 112-byte image and make no
sink call. `verify.py` now requires this for every such row, and the test
checks that there are 12 of them. Both mutants were added to
`rust_mutants.py`, and the oracle test kills each one. The model itself was
already correct and is unchanged.

## Results and limitations

The metrics:
- 84/84 rows derived, 0 halts
- 3/3 instantiations agree
- 72/72 state-step argument checks pass
- 84/84 real-tail rows are identical
- 13/13 byte controls detected
- 81/81 comparable rows match the model
- 15/15 Rust mutants killed

This is interpretation of target bytes under stubbed callees. It is not
native execution and not binary equivalence. These remain open:
- the state step `0x44d7b10` itself
- the recording sink `0x51fb310` and the recorder `0x51ca4e0`
- delta bytes 32..0xb0
- unwinding

No progress gate is requested. Next question: which caller of `0x551c978` or
`0x55fad3f` selects the recording instantiation `0x54f2840`, and what does
`0x51ca4e0` store for the update?
