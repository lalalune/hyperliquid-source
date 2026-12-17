# RE-010 #3925: which ledger event does vault creation record on node #115, and through which sink?

- Component ID: `vaults` (issue #3925). Follows `RE-010-node115-vault-ledger-events`, whose next question this is.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `d14cdc71dd` at the start. No reference source; the type and
  field names are strings the #115 serializer `0x53d2ff0` writes.
- Claim status: **observation** for the call census, the delta images, the sinks and receivers, and what
  `Vault::new` (`0x44ae320`) does after the move core. All of these come from interpreting the real bytes.
  The choice of `fee` by the flag byte is an **observation** from the static CFG plus runs of both tails
  (section 4; corrected after review, see "Review correction"), and the whole-byte reading of the flag test is
  an **observation** from runs of the real test and `je` for all 256 byte values (section 4, "Review correction 2").
  **Inference**, marked where used: that the frame key listed first in the users vector is the creator, and that
  the frame word converted to `usdc` is the initial deposit. **Unresolved**: the frame provenance before the
  entry points, and who drains the recorded rows.
- Scope included: the tails of the three bodies that call `Vault::new` through slot `0x64e7b90`, from each of
  the two points where the fee is chosen (the `xorpd` tail and the `movsd [0x459380]` tail) to their sink call;
  the flag test that selects between them, read as an intra-FDE CFG. Also `Vault::new` from the move-core return
  (`0x44ae5b3`) to `0x44ae3a7`, the LedgerDelta serializer on the recorded deltas, and the arithmetic branch of
  `0x421dc00`. Excluded: the start of each body (action decoding, guards), `Vault::new`'s validation before the
  move core (`RE-007-node115-vaults-closure`), the move core itself (`vaults-move-core-115`), the drop glue
  bodies, the sinks' own behaviour (`RE-010-node115-vault-ledger-events`), allocation failure and unwinding.

## Reproduce

```sh
d=research/work-items/RE-010-node115-vault-create-ledger-event
python3 $d/verify.py          # < 1 s; recomputes everything and must equal records.json byte for byte
(cd $d && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3 with Capstone 5.0.7 and `tools/x86_115.py` (unchanged). `--write` regenerates `records.json`. The
script checks the digest, the slots, the FDE extents and the call census. It then interprets the real bytes from
the stated entry points. Callees are recording hooks, except `0x421dc00` (its real bytes run in a second
interpreter, as in the ledger-event packet) and the serializer. The node is never executed. Frames and state
are controlled memory images.

## Evidence

### 1. Census (static)

Slot `0x64e7b90` (`R_X86_64_RELATIVE` → `0x44ae320`) is called three times in `.text`. Each caller is a body
of the family the ledger-event packet found for vault transfers, and each makes the same three calls in this
order:

| body (FDE) | `Vault::new` | `0x421dc00` | sink | receiver | mode byte |
|---|---|---|---|---|---|
| inner A `0x559ac10..0x559c260` | `0x559b1b4` | `0x559baae` | `0x559baf2`, slot `0x64ebc18` → `0x51fb310` (recording) | state `+0x7c0` | `+0x170a` |
| inner B `0x559e900..0x559ff73` | `0x559eea4` | `0x559f79e` | `0x559f7fe`, slot `0x64e6ad0` → `0x3fbb2a0` (discarding) | state `+0xb9b` | `+0xb9a` |
| arm `0x2c3d6a0..0x2c3e8ae` | `0x2c3dc3e` | `0x2c3e438` | `0x2c3e498`, slot `0x64e6ad0` (discarding) | state `+0xb9b` | `+0xb9a` |

`Vault::new` (`0x44ae320..0x44ae805`) calls no sink. Its slot calls are free (`0x64df4a0`), `0x64df4c0`,
`memcpy` (`0x64df508`) and the move core (`0x64e7bb0`, at `0x44ae5ad` after `mov r9d, 1` at `0x44ae5a7`). Its
direct calls are `0x44e0b60`, `0x44e1250` and `_Unwind_Resume`. `0x44e1250` starts with the LedgerDelta niche
decode (`0x44e125c`..`0x44e1274`: index = `word ^ 2^63` for a negative word, else `0x15`, the same decode as the
serializer), so it is read here as the LedgerDelta drop (inference from the shape).

### 2. What `Vault::new` does with the move core's result (real bytes from `0x44ae5b3`)

- **Ok.** The move core returned head `2^63+4` (`vaultDeposit`). `Vault::new` copies all 0xb0 result bytes to
  `rsp+0x238` and passes that copy to `0x44e1250`, which drops it. It then copies the new vault's 0xb8 bytes
  (`rsp+0xc8`) to output `+8` and stores 0 at output `+0` (Ok). The deposit delta goes nowhere else.
- **Err.** The move core returned `2^63+0x19` (`0x44ae5bb`). Result bytes `+0x10..+0x80` go to output
  `+0x10..+0x80`, output `+0` is 1 (Err), and `0x44e0b60` drops the new vault (`rsp+0xc8`). Output `+8..+0x10`
  and `+0x80..` are not written.

### 3. What the three bodies record (real bytes from the entry points below)

Entry and stop: inner A `0x559b989`..`0x559baf8`, inner B `0x559f679`..`0x559f804`, arm `0x2c3e2fb`..`0x2c3e49e`.
Every body builds the same delta and differs only in the sink:

| delta offset | content | instructions (inner A) |
|---|---|---|
| `+0x00` | `2^63+3` (`vaultCreate`) | `0x559b9f5` `movabs`, `0x559b9ff` `add rax,3`, `0x559ba03` store |
| `+0x08` | `usdc` = u64 frame word converted to f64 (`0x451210`/`0x450170` magic), divided by 1e6 (`0x4599a0`) | `0x559b98d`..`0x559b9e3` |
| `+0x10` | `fee` = 0.0 (`xorpd xmm0,xmm0`) on this tail; 10000.0 on the flag-0 tail (section 4) | `0x559b989` or `0x559b907`, `0x559b9ec` |
| `+0x18` | `vault`, the 20-byte frame address at `rsp+0x90` | `0x559b9c3`..`0x559b9da` |
| `+0x2c..+0xb0` | not written: the buffer's previous contents | |

The u64 frame word is `[rsp+0xb8]` in both inner bodies and `[rsp+0x88]` in the arm. The run with
`0x8000000000000401` gives `usdc` = `0x42a0c6f7a0b5ed8e`, which is the unsigned value divided by 1e6.

The serializer, run on each recorded delta, writes `{"type": "vaultCreate", "vault": … (+0x18), "usdc": … (+0x08),
"fee": … (+0x10)}`. These are the field offsets that `RE-010-node115-vault-ledger-events` lists for index 3.

The other sink arguments:

- users: `Vec{cap 2, ptr, len 2}` in a fresh 0x28-byte allocation. It holds the frame key at `rsp+0x210` (arm:
  `rsp+0x1e0`), then the vault address. Inference: the first key is the creator, the identity A that
  `RE-001-node115-vault-create-context` follows into `0x44ae320`;
- time: the 12 bytes at state `+0x60`;
- hash: when the dword at state `+0` is 1, `0x421dc00(out, mode = byte state+0x170a` (inner A) or `+0xb9a`
  (inner B, arm)`, a = [state+0x28], b = [state+8], c = 0)`. Otherwise it is 32 zero bytes and `0x421dc00` is not
  called. This is the same rule as the vault transfer bodies;
- inner B and the arm copy the delta (`memcpy` 0xb0 to `rsp+0x100` / `rsp+0xb0`) and pass the copy. Inner A passes
  the buffer itself.

So vault creation records a **`vaultCreate`** (index 3), not a `vaultDeposit`, and only inner A records it, through
the recording sink `0x51fb310` with the same receiver (`state+0x7c0`) as the vault transfer events. The move core's
own `vaultDeposit` for the initial deposit is dropped inside `Vault::new`. `fee` depends on the flag byte that is
also `Vault::new`'s `r8` (section 4): 10000.0 when it is 0, 0.0 otherwise.

### 4. The fee follows the flag byte (review correction; static CFG plus real-byte runs of both tails)

Each body tests one byte before building the delta, and the two sides of that test load different fees:

| | inner A | inner B | arm |
|---|---|---|---|
| flag byte | `r12b` = byte `[rsp+0xb0]` (`0x559b08e`) | `r12b` = byte `[rsp+0xb0]` (`0x559ed7e`) | byte `[rsp+0x18]`, stored once from `byte [rdi]` (`0x2c3d71f`, `0x2c3d722`) |
| same byte as `Vault::new`'s `r8` | `0x559b18e movzx r8d,r12b` | `0x559ee7e movzx r8d,r12b` | `0x2c3dc1b movzx r8d,byte [rsp+0x18]` |
| test, `je` to the flag-0 side | `0x559b40e test r12b,r12b`, `je 0x559b51f` | `0x559f0fe`, `je 0x559f20f` | `0x2c3deb3 cmp byte [rsp+0x18],0`, `je 0x2c3dfdc` |
| flag-0 side charges | slots `0x64e7170` (`0x559b58f`) and `0x64e7918` (`0x559b5b8`), `rdx = 0x2540be400` | same slots, same `rdx` | `0x2c3e04a`, `0x2c3e06e`, same `rdx` |
| flag-0 tail | `0x559b907 movsd xmm0,[0x459380]`, `jmp 0x559b98d` | `0x559f5f7`, `jmp 0x559f67d` | `0x2c3e27f`, `jmp 0x2c3e31d` |
| non-zero tail | `0x559b989 xorpd xmm0,xmm0` | `0x559f679` | `0x2c3e305` (block from `0x2c3e2fb`) |
| fee store (delta `+0x10`) | `0x559b9ec` | `0x559f6dc` | `0x2c3e37c` |

`0x459380` holds `00 00 00 00 00 88 c3 40` = f64 10000.0. The `jmp` skips the `xorpd`, and from the join to the
store the code is straight-line and does not write `xmm0`. `verify.py` builds each FDE's successor map (calls
assumed to return, which can only add paths) and checks, for all three bodies:

- from the flag-0 side the 10000.0 load is reachable and the `xorpd` is not;
- from the non-zero side the `xorpd` is reachable and the 10000.0 load is not;
- both sides reach the sink call, and neither side reaches an indirect jump;
- both charge slots are called with `rdx = 0x2540be400` only on the flag-0 side;
- no path from the flag load (store) through `Vault::new` to the test writes `r12` (inner bodies) or stores over
  `[rsp+0x18]` (arm). On that path `rsp` moves only by `Vault::new`'s two argument pushes and their
  `add rsp,0x10`.

The test reads the whole byte. `static.fee_branch` records each test instruction with its bytes and its `je`:
`test r12b,r12b` (`45 84 e4`) in both inner bodies and `cmp byte ptr [rsp+0x18],0` (`80 7c 24 18 00`) in the arm.
`flag_test_runs` runs those two real instructions for every byte value 0..0xff in each body (768 runs; the inner
bodies with `r12` = the value, as `movzx r12d` leaves it, the arm with the value at `[rsp+0x18]` in a patterned
frame) and stops at the first successor of the `je`. In all three bodies only 0 reaches the flag-0 side; the other
255 values, 1, 2 and 0x80 among them, reach the non-zero side and so the `xorpd` tail (fee 0.0).

The flag-0 tails run with the same frames and hooks as section 3 (`entry = fee_load`; the arm's flag-0 path
addresses the state through `rbp`, `0x2c3dfdc`/`0x2c3e275`, so that run enters with `rbp` = the state image,
which the no-fee entry loads from `[rsp+0x30]` itself). All six runs record head `2^63+3`, the same `usdc`,
`fee` = `0x40c3880000000000` (10000.0), the vault at `+0x18`, and the same sink, receiver, users, time and hash
as the no-fee runs. The serializer names the same three fields.

`RE-001-node115-vault-create-context` shows that on the creation path `0x2bdd3b0 -> 0x2c3c800 -> 0x2c3d6a0` the
pointed-to byte is the zero stored at `0x2bdd74d` and the arm calls `Vault::new` with `R8B = 0`. The arm's `r8`
load and its test read the same byte with no store between them (above), so that path takes the flag-0 side: it
charges `0x2540be400` (10,000 USDC in 1e6 units; `RE-010-node115-vault-dispatch` lists the extra 10,000,000,000
the direct `0x2c3d6a0` path requires) and builds `fee` = 10000.0 before the discarding sink. Which callers reach
inner A or inner B, and with which flag value, is not established.

## Review correction

The first version of this packet ran only the tails after the `0x370e9c0` call (`0x559b989`, `0x559f679`,
`0x2c3e2fb`) and concluded that `fee` is "the constant 0.0 at all three sites". A bytes review found the second
predecessor of each join, the `movsd [0x459380]` tail. Those runs are unchanged and still pass; they now describe
only the non-zero-flag side. The section 3 conclusion, the planned Rust and the controls were corrected; the flag
test, the CFG checks, the six flag-0 runs and three controls on the choice were added.

## Review correction 2

An evidence review found that the Rust tests used only the flag values 0 and 1, so the mutant
`fee: if flag & 1 == 0 {..}` passed all 12 tests although the bytes test the whole byte. Confirmed and fixed; the
model itself (`flag == 0`) was already right and is unchanged:

- `static.fee_branch.<body>` gains `test_insn` (mnemonic, operands, bytes) and `jcc_insn`; `flag_test_runs` holds
  the 768 real-byte runs of section 4. Existing records are unchanged;
- two new byte controls show that the runs see a partial-byte test: the arm's `cmp byte [rsp+0x18],0` becomes
  `test byte [rsp+0x18],1` (`0x2c3deb3` `80 7c` → `f6 44`, `0x2c3deb7` `00` → `01`), which sends the 128 even values,
  2 and 0x80 included, to the flag-0 side; inner A's `je` becomes `jns` (`0x559b412` `84` → `89`), which sends
  0..0x7f there;
- the Rust create tests read `test_insn`, `jcc_insn` and `flag_test_runs`, require a whole-byte zero test, and
  check `VaultCreate::from_frame` and `create_events` for all 256 flag values against the tail each value's run
  reaches (2 and 0x80 explicitly on the 0.0 side). The low-bit and top-bit (`flag & 0x7f == 0`) mutants join
  `rust_mutants.py`; both pass the previous tests and fail the new ones.

On the byte's domain: `Vault::new` zero-extends its `r8b` (`0x44ae4ed movzx edx,r8b`; `rdx` is not written again
before `0x44ae577 mov [rsp+0xc8],rdx`) into the +0 word of the context it passes to the move core
(`0x44ae596 lea rsi,[rsp+0xc8]`), the word `RE-001-node115-vault-create-context` calls the raw mode. The move core
reads that word (`0x44ae82a mov r15,[rsi]`) and compares it with 1 (`0x44ae82d`) and with 2 (`0x44ae911 cmp r15d,2`;
`raw_mode` in `src/vaults/src/deposit.rs`). So the byte is not shown to be a two-valued `bool`. Which values the
create bodies actually receive is still open, apart from the arm's `0x2bdd3b0` path (0).

## Implementation and comparison

Rust (MIT): [`src/vaults/src/ledger_events.rs`](../../../src/vaults/src/ledger_events.rs) now holds:

- `LedgerDelta::VaultCreate(VaultCreate { usdc, fee, vault })`: head `2^63+3`, `usdc` +0x08, `fee` +0x10, `vault`
  +0x18, written length 0x2c (`write_image` keeps the rest of the buffer, `from_image` reads it back);
- `VaultCreate::from_frame(amount, flag, vault)`: `usdc = amount as f64 / 1e6` and `fee` = `VAULT_CREATE_FEE`
  (10000.0) when the flag byte is 0, 0.0 otherwise;
- `create_sink_calls`: inner A's one recording sink call at `SITE_CREATE` (`0x559baf2`) for `[creator, vault]`;
- `create_events`: an accepted move yields the `vaultCreate` alone (no `vaultDeposit`), a rejected one nothing.

`src/vaults/tests/ledger_events_115.rs` replays this `records.json` in three tests: all 12 fee-tail runs of the
three bodies at the byte level (inner A's also through `create_sink_calls`), each reached by every flag value
whose `flag_test_runs` entry leads to that tail (all 256 values, after checking that `test_insn` is a whole-byte
zero test followed by `je`), the `2^63+1025` rounding (`0x42a0c6f7a0b5ed8e`) and the fee bits
`0x40c3880000000000`, the serializer field offsets of every run, the `Vault::new` Ok tail (the move core's delta
dropped), `create_events` for all 256 flag values, and the `vault_new_result` CFG facts. The mutants are in
`RE-010-node115-vault-ledger-events/rust_mutants.py` (ten for creation: fee ignores, inverts, or reads only the low
bit or the low seven bits of the flag, signed `usdc` conversion, `vault` at +0x10, tag `2^63+4`, users swapped in
either function, records on a rejected move).

`static.vault_new_result` (`new_result_branch` in `verify.py`) checks, for all three bodies, that `Vault::new`'s
result word is compared with 1 right after the call (`0x559b1be`, `0x559eeae`, `0x2c3dc48`) and that only the Ok
side of that `jne` reaches `0x421dc00` and the sink call (static CFG; the Err side is not run).

Controls change the real code (one to three bytes), and every control must fail its own check. 9/9 are detected:

1. inner A head `add rax,3` → `4` (`0x559ba02`);
2. inner B head `add rax,3` → `4` (`0x559f6f2`);
3. arm receiver `+0xb9b` → `+0xb9c` (`0x2c3e458`);
4. `Vault::new` Err constant `2^63+0x19` → `2^63+4` (`0x44ae5bd`): the Ok result is then treated as Err;
5. inner A flag-0 `jmp` lands on the `xorpd` (`0x559b910` `0x7c` → `0x78`): the run records fee 0.0;
6. arm flag-0 `jmp` lands on the `xorpd` (`0x2c3e288` `0x91` → `0x79`): the run records fee 0.0;
7. inner A `je` retargeted to its fall-through (`0x559b413`/`0x559b414` → 0): the CFG check sees the flag-0
   side reach the `xorpd`;
8. arm flag test made a low-bit test, `test byte [rsp+0x18],1` (`0x2c3deb3`/`0x2c3deb4` `80 7c` → `f6 44`,
   `0x2c3deb7` `00` → `01`): the flag runs send 128 values to the flag-0 side;
9. inner A `je` → `jns` (`0x559b412` `84` → `89`): the flag runs send 0..0x7f to the flag-0 side.

The original byte at each site is asserted before patching.

## Results and limitations

- Results:
  - 13 body runs (3 bodies × 2 tails × 2 amounts, and inner A with state dword 0);
  - the flag test and CFG reachability for all three bodies;
  - 768 flag-test runs (3 bodies × 256 byte values): only 0 takes the flag-0 side;
  - 2 `Vault::new` tails;
  - 6 serializer runs;
  - 9/9 controls.
- Not established:
  - what precedes the entry points: where the amount, the vault address and the first users key come from;
  - a run from the flag test to the tails: the test and its `je` run for every byte value, but the code between
    the `je`'s successors and the tails (the charges, the lookups on the non-zero side) is linked by the static
    CFG only and is not interpreted;
  - which callers reach inner A or inner B with which flag value, and what the flag means;
  - why the first users key and the amount mean what the inferences above say;
  - the behaviour of the drop glue `0x44e1250`/`0x44e0b60` beyond the call;
  - the consumer of the recorded rows.
- No progress gate is requested.

Next question: trace where the bodies get the `usdc` word (`[rsp+0xb8]`, arm `[rsp+0x88]`) and the first users
key (`[rsp+0x210]`, arm `[rsp+0x1e0]`) before the fee tails, to tie them to `Vault::new`'s arguments
(`RCX` = A, `RSI` = B in `RE-001-node115-vault-create-context`) and its initial-deposit argument.
