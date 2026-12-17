# RE-010 #3925: which ledger events does the recording vault transfer body `0x5594f60` hand to `0x51fb310`, and what does the recorder keep?

- Component ID: `vaults` (issue #3925). The recording sink `0x51fb310` is shared with the bridge lane
  (#3917, `RE-005-node115-bridge-request-mutation/ledger-sink-instantiation-roots`), which left it to this packet.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `38ea2d5bebba9dffb179aef42ad7de3485052142` at the start;
  the `0x421dc00` argument correction was made on origin/main `966514ceb`. No reference source; the field and
  type names below are strings the #115 serializer writes.
- Claim status: **observation** for the slot and call census, the serializer's variant names and field offsets,
  and the data movement from the move-core and split results to the sink and into the recorder's 0xf8-byte row.
  All of these come from interpreting the real bytes. **Inference**, marked where used: who the two
  20-byte addresses are, and the joins with the quantities named by earlier packets. **Unresolved**: what the
  state words and the mode byte that feed `0x421dc00` mean, the recorder's third mode, and who drains the
  recorded rows. The 32-byte value itself is the function modelled by `RE-005-node115-event-context-id`.
- Scope included: the tails of inner body A (`0x5594f60`, FDE `..0x5597261`) from the vault lookup to both
  recording-sink calls, on the deposit path and the withdrawal path. Also all of `0x51fb310` and the vector,
  mode-0 and empty-mode-2 paths of `0x51ca4e0`, and the LedgerDelta serializer `0x53d2ff0` for 22 of its 25
  variants. `0x421dc00` runs on its real bytes inside A's runs, on its arithmetic branch and (since review finding 2)
  its MessagePack branch with the real `0x38d3100`, `0x41d4eb0` and Keccak callees. Excluded: the start of
  A (gates, availability, lock checks), the move core and split bodies (stubbed with the result layouts of
  `vaults-move-core-115` and `vaults-split-body-115`), the ABI branch of `0x421dc00`, the clock, the
  allocator, the mode-2 time conversion and writer `0x4e3be20`, unwinding, and arm 44 / inner B beyond their call
  census.

## Reproduce

```sh
d=research/work-items/RE-010-node115-vault-ledger-events
python3 $d/verify.py          # ~1 s; recomputes everything and must equal records.json byte for byte
(cd $d && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vaults --test ledger_events_115
python3 $d/rust_mutants.py --outdir work/ledger-mutants   # new directory; 27/27 mutants must be caught
```

Python 3.12.3 with Capstone 5.0.7 and `tools/x86_115.py` (SHA-256 `9bcfa733…a0f`, unchanged). `--write`
regenerates `records.json`. The script checks the digest, the FDE extents and the slots. It then interprets the
real bytes from the stated entry points. Every callee outside the run bodies is a recording hook that checks its
arguments, except `0x421dc00`: its hook records the argument registers in `rdi, rsi, rdx, rcx, r8` order and
runs the function's real bytes with them in a second interpreter. There every direct call and every slot whose
`R_X86_64_RELATIVE` target lies in `.text` runs the real bytes too; only `memcpy` and the allocator slots
(`0x64df480` malloc, `0x64df588` realloc from `finish_grow` `0x43bd5cb`, `0x64df4a0` free) are hooked, and the
run must free every block it allocates.
The node is never executed. The frames, state and vault objects are controlled memory images, not captured node
state.

## Evidence

### 1. Census (static)

All nine slots are `R_X86_64_RELATIVE`. Slot `0x64df508` is a `.rela.dyn` type-6 import of `memcpy`.

| slot | target | role here |
|---|---|---|
| `0x64ebc18` | `0x51fb310` | recording sink |
| `0x64e6ad0` | `0x3fbb2a0` | discarding sink (`finalized-withdrawal-ledger-event`) |
| `0x64e7bb0` / `0x64e7bd8` | `0x44ae810` / `0x44af2f0` | move core / split body |
| `0x64e6ad8` | `0x446b3f0` | list element |
| `0x64df480` / `0x64df4a0` | `0x6355830` / `0x635de30` | allocate / free |
| `0x64e0990` | `0x1629690` | clock (`RE-001-node115-foundation-utc-time`) |
| `0x64ebbd8` | `0x5962a80` | record-vector growth |

Each of the three vault transfer bodies makes the same four slot calls in the same order: move core, sink,
split, sink. Arm 44 (`0x2c3f5e0`) uses `0x2c40022`, `0x2c405a9`, `0x2c41138` and `0x2c41278`. Inner A uses
`0x5595a4b`, `0x5595fcc`, `0x5596c18` and `0x5596d37`. Inner B (`0x55988f0`) uses `0x5599395`, `0x5599921`,
`0x559a591` and `0x559a6cd`. Only A calls the recording slot; arm 44 and B call the discarding one. Over `.text` there are
26 `ff 15` calls of `0x64ebc18` and 52 of `0x64e6ad0`. These are the bridge packet's counts.

### 2. The LedgerDelta variants (serializer `0x53d2ff0`, interpreted)

The serializer computes `index = word ^ 2^63` when the first word is negative, and 0x15 otherwise. It then
jumps through the table `0x9237b4`. Each niche word `2^63 + i` was run with recording hooks on the field writers
`0x509a2b0` (type tag), `0x506d150` (address), `0x507efc0` (f64), `0x5079ee0` (u64) and `0x5b2c010` (close).

Type names: 0 `withdraw`, 1 `deposit`, 2 `welcomeBonus`, 3 `vaultCreate`, 4 `vaultDeposit`,
5 `vaultWithdraw`, 6 `vaultDistribution`, 7 `vaultLeaderCommission`, 8 `hip3LiquidatorDeposit`,
9 `hip3LiquidatorWithdraw`, 10 `liquidation`, 11 `funding`, 12 `internalTransfer`, 13 `accountClassTransfer`,
14 `subAccountTransfer`, 15 `spotTransfer`, 16 `spotGenesis`, 17 `rewardsClaim`, 18 `accountActivationGas`,
22 `cStakingTransfer`, 23 `activateDexAbstraction`, 24 `borrowLend`. Indices 19 and 20 call `0x53d4870` before any
tag, and 21 is the dataful variant; these are not named here. Complete field lists (all returned normally):

| index | type | fields (delta offset, writer) |
|---|---|---|
| 0 | `withdraw` | `usdc` +0x08 f64, `nonce` +0x10 u64, `fee` +0x18 f64 (same as the bridge packet) |
| 3 | `vaultCreate` | `vault` +0x18 address, `usdc` +0x08, `fee` +0x10 |
| 4 | `vaultDeposit` | `vault` +0x10 address, `usdc` +0x08 |
| 5 | `vaultWithdraw` | `vault` +0x30, `user` +0x44, `requestedUsd` +0x08, `commission` +0x10, `closingCost` +0x18, `basis` +0x20, `netWithdrawnUsd` +0x28 |
| 6 | `vaultDistribution` | `vault` +0x10, `usdc` +0x08 |
| 7 | `vaultLeaderCommission` | `user` +0x10 address, `usdc` +0x08 |

The rows for 1, 2, 12 and 14 are in `records.json`. For the variants that stop at an unmodelled writer, the
partial field lists are there too.

### 3. What inner body A records (real bytes from `0x55958d7` and `0x5596b49`)

**Deposit** (entered at `0x55958d7`, where the vault key is staged for the lookup `0x4de3ad0`):

- The lookup receives the 20-byte key built at `0x55958d7`..`0x559590b`. Instructions
  `0x5595942`..`0x5595968` copy the same bytes into the frame at `+0x13c`.
- The move core receives:
  - result buffer `rsp+0x290`;
  - the vault object;
  - the source address assembled at `rsp+0xf0`;
  - the amount;
  - the block time copied from state `+0x60` (12 bytes at `rsp+0x210`);
  - `r9b = 0`;
  - context words `(list element 0 of +0x1330, +0x80, +0x670)`.
- With the success head `2^63+4` (`vaults-move-core-115` rule 8: `usdc = amount/1e6` at +8, vault at +0x10), A
  passes all 0xb0 result bytes verbatim to the sink at `0x5595fcc`. This includes the 0x8c bytes past the
  0x24 that rule 8 writes.
- The sink receives:
  - receiver: state `+0x7c0`;
  - users: `Vec{cap 2, ptr, len 2}` in a fresh 0x28-byte allocation, holding the move core's source address
    and then the vault key;
  - time: the 12 bytes at state `+0x60`;
  - hash: when the dword at state `+0` is 1 (`0x5595f62`), the 32 bytes that
    `0x421dc00(out = rsp+0x150, mode = byte state+0x170a, a = [state+0x28] (rdx), b = [state+8] (rcx), c = 0)`
    writes (`0x5595f6c mov rcx,[r12+8]`, `0x5595f71 mov rdx,[r12+0x28]`, `0x5595f76 movzx esi,byte [r12+0x170a]`,
    `0x5595f87 xor r8d,r8d`). Otherwise the hash is 32 zero bytes and the function is not called;
  - delta: `vaultDeposit`.
- The hash is the function of `RE-005-node115-event-context-id`, which reads the same argument order (`rdx` a,
  `rcx` b). Its crate `src/node115-event-context-id` computes it as `event_context(mode, a, b, 0)`; this gate
  pattern is its `spot_deploy_charge_context`. The value depends on the order: the base words mix
  `s = (a*K + b)*K`, and the overlay writes `len(a)`, `a` first. With the fixture's mode 2 and
  `a = 0x35be86638dd45dc4` (above `0x19067a34`, the arithmetic branch), the real bytes write
  `ab8a05df0de64818ad03 08 35be86638dd45dc4 08 890014ba6959c492 00 ea2203`, and `verify.py` checks that this
  equals RE-005's arithmetic reading of the bytes. That fixture word takes the arithmetic branch for every mode,
  so it cannot show that the mode matters (review finding 2); the gate and mode runs below do.
- Gate and mode runs (review finding 2), all deposits with the same move-core result:
  - state dword 3 and 0x101: no `0x421dc00` call, 32 zero bytes. The gate `cmp dword [r12],1` compares the
    whole dword, so a low-bit or low-byte test is wrong;
  - `[state+0x28] = 0x10000000`: mode 0 is arithmetic, mode 2 takes the MessagePack branch (`0x421de5b` calls
    `0x38d3100`);
  - `[state+0x28] = 0x20000000`: mode 2 is arithmetic (`a > 0x19067a34`), mode 3 takes the MessagePack branch
    (`0x0d377be0 < a <= 0x2a166de8`).

  | `a`, mode | branch | real 32 bytes |
  |---|---|---|
  | `0x10000000`, 0 | arithmetic | `081fe9ecb2a470a10999 04 10000000 08 890014ba6959c492 00 e8953f71a84a8b` |
  | `0x10000000`, 2 | MessagePack | `4f1d6e90072bfd8fbc55 04 10000000 08 890014ba6959c492 00 05de57dc9b5096` |
  | `0x20000000`, 2 | arithmetic | `b3dce9ecb2ae55c6b556 04 20000000 08 890014ba6959c492 00 a5953f71a22fb1` |
  | `0x20000000`, 3 | MessagePack | `b6b3897216e4fdea7a08 04 20000000 08 890014ba6959c492 00 f398ba8c2f4408` |

  `verify.py` checks each against RE-005's reading of its branch: the arithmetic words, or Keccak-256 (written
  in `verify.py` from the reference description, rate 136, delimiter 1) of the MessagePack array
  `93 ce <a> cf <b> 00`, then the same overlay. Both pairs differ, so the mode byte changes the value.
- If the move core returns `2^63+0x19` (Err), the code ends at `0x5596539` with no sink call.

**Withdrawal** (entered at `0x5596b49`, the second vault lookup):

- The split body receives:
  - result `rsp+0x290`;
  - the vault object;
  - the depositor rebuilt at `rsp+0x60` from the same frame slots;
  - the amount, `xmm0` and the block time;
  - the same three context words at `rsp+0x150`.
- `vaults-split-body-115` gives its result layout: head `2^63+5` at +0, leader option at +0xb8 (`2^63+7` or
  `2^63+0x19`).
- **Leader event first.** When the option is present, A copies 0xa8 bytes after the option word. It allocates one
  20-byte key (`0x543bf40(1, 0x14)`) holding the leader from vault object `+0xa0`. It then calls the sink at
  `0x5596d37` with users `[leader]` and delta = result `+0xb8..+0x168`, a `vaultLeaderCommission`.
- **Withdrawal event second.** A then jumps back to the shared block `0x5595df0` and calls the sink at
  `0x5595fcc`. The users are `[depositor, vault]` and the delta is result `+0..+0xb0`, a `vaultWithdraw`. Both
  calls carry the same hash: `0x421dc00` runs twice with the same registers, into `rsp+0x60` before the leader
  event (`0x5596ce3 mov rcx,[r12+8]`, `0x5596ce8 mov rdx,[r12+0x28]`) and into `rsp+0x150` before the
  withdrawal.

**Correction (review of `90783f23f`).** The first version of this section wrote the call as
`0x421dc00(out, byte state+0x170a, [state+8], [state+0x28], 0)`, and its hook recorded `[rsi, rcx, rdx, r8]`,
so `records.json` listed `b` before `a`. The bytes above load `a` (`rdx`) from `+0x28` and `b` (`rcx`) from `+8`.
The hook now records `[rdi, rsi, rdx, rcx, r8]`, the stand-in pattern that filled the 32 bytes is replaced by the
real function's output, and control 9 moves the `a` load to `+8`. The superseded `records.json` is in Git history
at `90783f23f`.
- With the option empty, only the `vaultWithdraw` event is recorded.
- With the head `2^63+0x19`, A ends at `0x5596e22` with no sink call.

Inference: the users vectors list the addresses whose ledgers each update concerns.

Joining the serializer offsets with the split layout of `vaults-split-body-115` gives:

| serializer field | split-body quantity |
|---|---|
| `requestedUsd` | `limit/1e6` |
| `commission` | leader credit `max(raw,0)/1e6` |
| `closingCost` | `gap_b/1e6` |
| `basis` | `units/1e6` |
| `netWithdrawnUsd` | `keep/1e6` |
| `vault` / `user` | the two keys |
| `vaultLeaderCommission.usdc` | `+0xc0`, the same leader credit |

### 4. What `0x51fb310` and `0x51ca4e0` keep

Arguments: `rdi` self (state `+0x7c0`), `rsi` users, `rdx` time, `rcx` hash, `r8` delta.

**Discard rule.** `0x51fb367`..`0x51fb370` computes `0 - [self+0x798]` and branches on no overflow. When the word
is `2^63` (a None niche), the run frees the user keys (`cap*20` bytes, slot `0x64df4a0`, third argument 0). It
then drops the delta (`0x51c1890`) and returns. There is no clock read and no recorder call.

**Record.** Otherwise the sink reads the clock into a local `now` (slot `0x64e0990`) and builds one 0xf8-byte row:

| row offset | content |
|---|---|
| `+0x00` | users `Vec` (cap, ptr, len) |
| `+0x18` | delta (0xb0 bytes) |
| `+0xc8` | hash (0x20) |
| `+0xe8` | block time (0xc) |
| `+0xf4` | 4 bytes never written by `0x51fb310` |

It calls `0x51ca4e0` with:

- `rec = self+0x798`;
- the byte `self+0xb68`;
- `&now`;
- `&row`;
- a copy of the 24 bytes at `self+0xb50`.

`0x51ca4e0` dispatches on the word at `rec+0xb0` (state `+0x1008`). `0x51ca4f4`..`0x51ca51d` compute
`index = word ^ 2^63` for a negative word and 1 otherwise; index 0 takes the writer path, index 1 the vector
path (so `2^63+1` would also append, an encoding the niche never stores), and every other index the timed path:

- **Non-negative (vector mode).** The row is appended at `ptr + len*0xf8` and `len` is incremented. When
  `len == cap`, growth through slot `0x64ebbd8` runs first. Earlier rows are untouched. `now` is not stored in
  this mode, so the bridge packet's "wall-clock time beside the block time" holds only for the other modes.
- **`2^63` (mode 0).** `0x4e3c5a0(rec, &now, &row)` runs, then the tail jump to `0x51c15a0` drops the row.
- **`2^63+k`, k ≥ 2.** If the dword at `copy+8` (`self+0xb58`) is 0, the row is only dropped. The other branch
  (clock, `self+0xb68` flag, writer `0x4e3be20`) was not run.

Coverage of the bodies run:

| body | instructions executed | not executed |
|---|---|---|
| `0x51fb310` | 82/87 | the unwind landing pad |
| `0x51ca4e0` | 59/174 | the mode-2 conversion path and cleanups |
| A | 324/1,606 | the ranges are listed in `records.json` |
| `0x421dc00` | 189/309 | the ABI branch (its MessagePack callees ran but are not counted here) |

## Implementation and comparison

Rust (MIT): [`src/vaults/src/ledger_events.rs`](../../../src/vaults/src/ledger_events.rs). It holds:

- `VaultDeposit`, `VaultWithdraw` and `VaultLeaderCommission` as `LedgerDelta` variants with their exact 0xb0-byte
  images: heads `2^63+4`, `2^63+5`, `2^63+7` and the serializer's field offsets. `write_image` writes only the
  head and fields (0x24, 0x58 and 0x24 bytes) and keeps the rest of the buffer, because A forwards the result
  buffers verbatim. `from_image` reads them back;
- A's emission order, at the byte level (`deposit_sink_calls` and `withdraw_sink_calls` on the result buffers)
  and typed (`deposit_events` from `deposit::MoveOutcome`, `withdraw_events` from `split::SplitOutcome`): the
  leader event before the withdrawal, and nothing for head `2^63+0x19`;
- `context_hash`: the state dword gate and `node115_event_context_id::event_context(mode, [+0x28], [+8], 0)`;
- `LedgerSink::record`: discard with no clock read for `None`, otherwise one clock read and a vector append, the
  writer hand-off (mode 0), or a drop for a timed mode with length 0. The row image (`LedgerRow::image`) is
  the 0xf4 bytes `0x51fb310` writes.

`src/vaults/tests/ledger_events_115.rs` replays `records.json` (std-only JSON reader, 9 tests; three more replay
`RE-010-node115-vault-create-ledger-event` for `vaultCreate`). It checks the
twelve A runs (sites, users, time, hash and delta of every sink call, at the byte level and from typed outcomes),
the hash against the real `0x421dc00` output (swapping `a` and `b` changes it; the four mode runs and the two
gate runs pin the mode and the whole-dword gate), the field offsets against the
serializer rows for indices 4, 5 and 7, and the nine sink runs (row images with the run's key pointer, mode 0's
`now` and row, mode 2's drop). `rust_mutants.py` copies the crate to a new directory and applies 27 mutants of
the module (argument order, gate, low-bit gate, mode ignored, field offsets, tag, option offset, users order,
emission order, row layout, clock order, timed length, dispatch index, and ten on `vaultCreate` and the create
emission). All 27 fail at least one test. The two review-finding mutants (`event_context(0, ..)` and
`state_tag & 1 == 1`) passed the previous 8 tests; the two `vaultCreate` flag mutants (`flag & 1 == 0`, a later
review finding, and `flag & 0x7f == 0`) passed the previous 12 tests and fail the create tests that now cover all
256 flag values (`RE-010-node115-vault-create-ledger-event`, "Review correction 2").

Not modelled in Rust: the writers `0x4e3c5a0`/`0x4e3be20`, Vec growth policy, allocation failure, and the
callers that would feed `LedgerSink::record` (A's frame provenance).

Byte controls change one byte of the real code each. Every control must fail its own check, and 10/10 are
detected:

1. serializer `vault` field `+0x10` → `+0x18` at `0x53d3f82`;
2. sink receiver `+0x7c0` → `+0x7c8` at `0x5595fab`;
3. users length 2 → 1 at `0x5595f41`;
4. hash gate `cmp [r12],1` → 2 at `0x5595f66`;
5. leader key `+0xa0` → `+0xa4` at `0x5596c9a`;
6. row delta copy 0xb0 → 0xa8 at `0x51fb3fb`;
7. vector stride 0xf8 → 0xf0 at `0x51ca544`;
8. gate `jno` → `jo` at `0x51fb370`;
9. hash `a` load `[r12+0x28]` → `[r12+0x08]` at `0x5595f75` (the `rdx` load at `0x5595f71`);
10. `0x421dc00` mode split `cmp sil,2` → `cmp sil,3` at `0x421dc1a`: mode 2 with `a = 0x10000000` then stays
    arithmetic and no longer equals the MessagePack reading.

The original byte at each site is asserted before patching.

## Results and limitations

- Results:
  - variants: 22/25 named, 10 with complete field lists;
  - inner A: 12 runs (two deposits, the move-core Err, withdrawals with and without commission, the empty split,
    two gate runs and four mode runs);
  - sink: 9 runs (vector, full vector, None, mode 0, mode 2 unset);
  - controls: 10/10;
  - Rust: 9/9 replay tests pass (12/12 with the create tests); 27/27 mutants caught.
- Not established:
  - the meaning of the state dword `+0`, the words `+8` and `+0x28` and the mode byte `+0x170a` that feed
    `0x421dc00` (the 32-byte value follows `RE-005-node115-event-context-id`; its arithmetic and MessagePack
    branches ran here, the ABI branch did not);
  - the recorder's mode 2 with a nonzero length;
  - the consumer of the record vector;
  - the provenance of the frame slots before the two entry points. The depositor identity rests on the move core's
    and split body's source-address arguments, and the vault identity on the lookup key.
- Arm 44 and inner B were not interpreted. Their identical call pattern and the discarding sink's behaviour
  (`finalized-withdrawal-ledger-event`: it reads only users and delta) mean those threads build the same events
  and drop them; that is an inference.
- No progress gate is requested.

Next question: interpret the create-vault body `0x44ae320`, which reaches the same move core with `r9d = 1`,
to see whether it records a `vaultCreate` or a `vaultDeposit`, and through which sink. Answered by
`RE-010-node115-vault-create-ledger-event`: `Vault::new` drops the move core's `vaultDeposit`, and the recording
create body `0x559ac10` records a `vaultCreate` through `0x51fb310`.
