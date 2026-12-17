# RE-010 #3925: which ledger event does vault creation record on node #115, and through which sink?

- Component ID: `vaults` (issue #3925). Follows `RE-010-node115-vault-ledger-events`, whose next question this is.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `d14cdc71dd` at the start. No reference source; the type and
  field names are strings the #115 serializer `0x53d2ff0` writes.
- Claim status: **observation** for the call census, the delta images, the sinks and receivers, and what
  `Vault::new` (`0x44ae320`) does after the move core. All of these come from interpreting the real bytes.
  **Inference**, marked where used: that the frame key listed first in the users vector is the creator, and that
  the frame word converted to `usdc` is the initial deposit. **Unresolved**: the frame provenance before the
  entry points, and who drains the recorded rows.
- Scope included: the tails of the three bodies that call `Vault::new` through slot `0x64e7b90`, from the
  point after their `0x370e9c0` call to their sink call. Also `Vault::new` from the move-core return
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
| `+0x10` | `fee` = 0.0 (`xorpd xmm0,xmm0`) | `0x559b989`, `0x559b9ec` |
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
own `vaultDeposit` for the initial deposit is dropped inside `Vault::new`. `fee` is the constant 0.0 at all three
sites.

## Implementation and comparison

No Rust in this packet. `src/vaults/src/ledger_events.rs` models the transfer events; adding a `VaultCreate`
variant (head `2^63+3`, `usdc` +0x08, `fee` +0x10 = 0.0, `vault` +0x18, written length 0x2c) and the create-path
emission is the next step. Controls change one byte of the real code each, and every control must fail its own
check. 4/4 are detected:

1. inner A head `add rax,3` → `4` (`0x559ba02`);
2. inner B head `add rax,3` → `4` (`0x559f6f2`);
3. arm receiver `+0xb9b` → `+0xb9c` (`0x2c3e458`);
4. `Vault::new` Err constant `2^63+0x19` → `2^63+4` (`0x44ae5bd`): the Ok result is then treated as Err.

The original byte at each site is asserted before patching.

## Results and limitations

- Results:
  - 7 body runs (3 bodies × 2 amounts, and inner A with state dword 0);
  - 2 `Vault::new` tails;
  - 6 serializer runs;
  - 4/4 controls.
- Not established:
  - what precedes the entry points: where the amount, the vault address and the first users key come from;
  - why the first users key and the amount mean what the inferences above say;
  - the behaviour of the drop glue `0x44e1250`/`0x44e0b60` beyond the call;
  - the consumer of the recorded rows.
- No progress gate is requested.

Next question: add `VaultCreate` and the create-path emission to `src/vaults/src/ledger_events.rs` and test them
against this `records.json`. Then trace where the arm and inner bodies get the `usdc` word, to tie it to the
`Vault::new` initial-deposit argument.
