# RE-012: what the #115 startup pollers do differently in `run-validator` and `run-non-validator`

- Component ID: `node-runtime` (issue #3927, task RE-012). This answers the open question of
  [RE-012-i3927-spawn-site-modes](../RE-012-i3927-spawn-site-modes/README.md): which launches of the twin
  startup pollers `0x2aeaef0` and `0x2cb6500` each run mode reaches.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `origin/main` `c49a61bd9a`. No external or unlicensed source was used.
- Claim status: observation, re-derived by `verify.py` from the pinned ELF. Decoding, reachability and the
  byte tracker come from the helper chain of
  [RE-012-i3927-validator-gossip-fallback](../RE-012-i3927-validator-gossip-fallback/README.md) (pinned by
  SHA-256 `c9a23652…f82dc7`), which loads
  [RE-012-node115-nonvalidator-mode2-startup-route](../RE-012-node115-nonvalidator-mode2-startup-route/README.md).
  The two decision fragments are run on the shared interpreter `tools/x86_115.py`. Mode values 2 = `run-non-validator`
  and 1 = `run-validator` are the executor stores re-checked below. Service names come from the
  [Tokio](../RE-012-i3927-forever-service-census/README.md) and
  [thread](../RE-012-i3927-thread-forever-census/README.md) censuses. Field names in the assertion come from its
  message only.
- Scope included: both poller FDEs (normal-flow reachability), their mode test and join, the validator-only code,
  every poller call into a launch entry, the mode and chain bytes carried to the alerter launcher `0x5a69e60`, the
  Mainnet write-flag assertion and the alerter's launch gate. Scope excluded: what the launch callees do after they
  start, exception edges, and callee writes into the tracked poller bytes. The contents of the address set are
  cited, not re-derived. This packet adds no byte window and changes no gate.

## Result

**One mode test per poller.** The executors store the mode byte right before each call: `0x2ae4604` stores 2 and
`0x2ae5469` stores 1 before the calls `0x2ae4627` and `0x2ae548c` to `0x2aeaef0`. The twin executor stores them at
`0x2cde6d0` and `0x2cdf567` before the calls `0x2cde6f4` and `0x2cdf58b` to `0x2cb6500`. In each poller,
`[rbx+0x38]` appears three times: the entry copy, the test and the join's `lea`.

| Poller | Mode test | Mode 2 jumps to | Join closure | Validator arm | Validator only |
| --- | --- | --- | --- | --- | --- |
| `0x2aeaef0` | `0x2aeb5d8 cmp byte [rbx+0x38],2` | `0x2aebb0a` | 1,775 insns | 2,003 insns | 228 insns |
| `0x2cb6500` | `0x2cb6bf8` | `0x2cb712a` | 1,735 insns | 1,963 insns | 228 insns |

Mode 2 jumps straight to the join. The validator arm reaches the same join, and the join closure lies inside the
validator arm. So, inside the poller, `run-non-validator` runs a subset of what `run-validator` runs. The only
difference is the 228-instruction validator-only block, plus whatever the shared code does with different data.

**The validator-only block.** In both twins (same code at a fixed offset of `0x1cb620`; the cold blocks differ):

1. It calls `0x2c7ee90`, the `node_config.json` FileModTimeTracker constructor
   ([RE-015-node115-node-config-watcher](../RE-015-node115-node-config-watcher/README.md)). A failure panics through
   `unwrap_failed` with `failed to load node config` at `node/src/hl_node.rs:444:43`. If the last load failed, it
   logs the `Last load of FileModTimeTracker failed: ` template (`0x443c67`) through slot `0x64e0b18`.
2. It parses the validator wallet key with `0x15ae7f0` and derives the 20-byte address with `0x16a22e0` (as in
   [RE-012-node115-wallet-key-loader](../RE-012-node115-wallet-key-loader/README.md)). A bad key panics with
   `invalid validator wallet key` at `node/src/hl_node.rs:446:56`.
3. `cmp byte [rbx+0x72],3` tests the chain byte. Any chain other than 3 skips straight to the join. On chain 3, a
   loop over a lazily initialised 20-byte-key set (static `0x64fdbb0`, once state `0x64fdbc8`, iterator `0x2387b20`)
   skips the check when the address is in the set.
   [RE-015-node115-chain-set-selectors](../RE-015-node115-chain-set-selectors/README.md) decodes that static. Its
   initializer `0x46e8b90` builds five keys, `5795ab6e71ecbefa255fc4728cc34893ba992d44` plus the four tag-3 keys.
   That packet left the consumer's policy open; this is the consumer, and membership exempts a validator from the
   assertion. Otherwise it evaluates the assertion `!write_trades && !write_fills && !write_raw_book_diffs
   && !write_order_statuses && !write_misc_events && write_user_clearinghouse_states.is_none()` at
   `node/src/hl_node.rs:453:17`. Its inputs are poller bytes `+0x60..+0x64` and the Option word at `+0x78`, whose
   `None` is `0x8000000000000000`.

The interpreter runs the flag split (`0x2aeb927`, 15 bytes) and the decision `0x2aeba5f` to `0x2aebaae` (pass) or
`0x2aee5d9` (panic) for all 32 combinations of the five bytes (0 or 1) and both Option states. It does the same for
the twin (`0x2cb6f47`, `0x2cb707f` → `0x2cb70ce` / `0x2cb9b3e`). In 64 + 64 cases it panics exactly when one of the
bytes is 1 or the Option is `Some` (63 panics each). The verifier checks the producers of those inputs and that
nothing else on the arm writes them.

**Every poller launch is on the shared code.** Each poller has nine calls into a launch entry. All are in the join
closure, so both modes reach them. None is in the validator-only block:

| `0x2aeaef0` | `0x2cb6500` | Launch |
| --- | --- | --- |
| `0x2aebdc7` | `0x2cb73e7` | `node artifact updater` thread (slot → `0x4ec71b0`) |
| `0x2aebe8a` | `0x2cb74aa` | time lock alerter threads (slot → `0x5a69e60`, gated below) |
| `0x2aecf5d` | `0x2cb857d` | `validator connection listener` (`0x2ad5600`) |
| `0x2aed23e` | `0x2cb885e` | `gossip connection listener` (`0x2ad5280`) |
| `0x2aed2f5` | `0x2cb8915` | `node slow abci_state driver` thread (slot → `0x5a6cbc0`) |
| `0x2aed348` | `0x2cb8968` | `node save visor_abci_state` thread (`0x15d63c0`) |
| `0x2aedd45` | `0x2cb92d4` | `update outcome meta cache` (`0x15d6310` / `0x2a90f00`) |
| `0x2aee220` | `0x2cb9751` | `node_evm_request_handler` (`0x15d6310` / `0x2a911a0`) |
| `0x2aee360` | `0x2cb9890` | `node handle client blocks` thread (`0x15d63c0`) |

The startup future call (`0x2aec151` → `0x2af0660`, `0x2cb7771` → `0x2cbbbe0`) is also on the shared code. Inside the
futures, the validator services are gated by mode ([spawn-site-modes](../RE-012-i3927-spawn-site-modes/README.md)).

**The alerter gate reads the mode.** The verifier runs the helper's byte tracker from the entry copy to the alerter
call in both twins. The mode byte (`+0x28`) reaches `+0x38`, `+0xb8`, `+0x100` and `+0x140`, and the call passes
`rsi = S+0x140`. The chain byte (`+0x70`, parent `+0x1e8`) reaches `edi`. The interpreter runs `0x5a69ee6` to
launch `0x5a69f30` or skip `0x5a6a4eb` over all 32 inputs: override read Ok(0/1/2) or Err, chain 0..3, and mode 1 or 2.
The result matches this rule: Ok(0) and Ok(1) decide; Err and Ok(2) launch only when the chain is 3 and the mode is
not 2. Ok(2) is the missing-file case, per
[RE-012-node115-time-lock-selection](../RE-012-node115-time-lock-selection/README.md). That packet left the
second-argument byte's "wider startup type" open. It is the run mode, so without an override file, chain 3 starts
the two alerter threads under `run-validator` and not under `run-non-validator`. `TimeLockAlerter::launch` in
`src/node-runtime/src/time_lock.rs` already encodes the same rule with `startup_tag`.

## Reproduce

```sh
python3 research/work-items/RE-012-i3927-poller-mode-partition/verify.py          # check (about 4 s)
python3 research/work-items/RE-012-i3927-poller-mode-partition/verify.py --write  # regenerate records.json
(cd research/work-items/RE-012-i3927-poller-mode-partition && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, capstone 5.0.7, `tools/x86_115.py` (digest in [offline.log](offline.log)). The binary is only read.
The interpreter runs isolated fragments from given register and stack values; the target is never executed.

The verifier rejects seven corrupted copies (reasons in `records.json`):
- the mode-2 `je` retargeted into the validator arm (`0x2aeb5dc`);
- the validator-only `call 0x2c7ee90` retargeted to the thread launcher (`0x2aeb602`);
- the twin's Mainnet immediate 3 changed to 2;
- `or al, dl` at `0x2aeba80` changed to `and al, dl` (the assertion table diverges);
- the alerter's mode immediate at `0x5a69f04` changed from 2 to 1 (the gate table diverges);
- the twin's `add rax, 0x140` before the alerter call changed to `0x148` (the carry breaks);
- the tracker error-word displacement `rsp+0x3278` at `0x2aeb6a7` changed to `0x3270`.

## Limits

- Reachability is over-approximate normal flow inside each FDE (both edges of every branch, calls return). "Shared"
  means reachable from the join in both modes, not that it runs. Exception edges are not followed.
- The byte tracker processes the window from the join to the alerter call linearly and assumes callees do not write
  the tracked poller bytes (as in the helper packet).
- The census of `[rbx+0x38]` operands is syntactic. The mode carry beyond those operands is tracked only up to the
  alerter call, plus the startup-future input already tracked by the helper packet.
- The fragments are run from the documented producers. The verifier checks that no other instruction on the validator
  arm writes their registers or stack slots, but it does not model callee writes into those stack slots.
- The exemption set's contents are cited from RE-015-node115-chain-set-selectors. Here the verifier checks only the
  chain test, the loop's skip edge and the assertion. The CLI options behind poller bytes `+0x60..+0x64` and `+0x78`
  are named only from the assertion text.

## Implementation and comparison

No Rust change and no byte comparison. The constraints for the reconstruction are:
- `run-validator` loads `node_config.json` and the validator wallet key before the startup future, panicking at
  `hl_node.rs:444` and `:446` on failure.
- On chain 3 (Mainnet), `run-validator` with an address outside the exemption set panics at `hl_node.rs:453` if any
  of the five write flags is set or a user-clearinghouse-states value is given.
- `run-non-validator` does none of this.
- Both modes start the nine poller launches. Only the alerter launch depends on the mode.

The tracker value is `ValidatorConfig`. [RE-012-node115-file-mod-time-tracker](../RE-012-node115-file-mod-time-tracker/README.md)
binds `0x26a3270` to `read_from_file::<ValidatorConfig>`, and its JSON visitor has the keys `key` and `sentry_ips`
(at most two IPv4 addresses, [RE-008-i3926-sentry-ips-595a600](../RE-008-i3926-sentry-ips-595a600/README.md)). The
poller copies the 0x80-byte tracker to `rsp+0x3210` and passes the 32 bytes at tracker `+0x30` (`ValidatorConfig`
`+0x18`, after its three-word IPv4 vector) to the key parser at `0x2aeb79c`. So the wallet comes from
`ValidatorConfig.key`. The same block reads tracker `+0x68` (`rsp+0x3278`) as an optional `anyhow::Error`: when it
is nonzero, the block formats it with `<&anyhow::Error as Display>::fmt` (`0x29b0270`) into the
`Last load of FileModTimeTracker failed: ` warning, then drops it through its vtable (`0x2aebaec..0x2aebafc`). The verifier pins these 17 instructions and 2 `lea` targets in `0x2aeaef0` only.
[RE-015-node115-node-config-watcher](../RE-015-node115-node-config-watcher/README.md) infers `reloads: u64` for that
word, which the constructor zeroes. The poller's use shows it is the last load error, `None` at construction. Next step: give `hl-node run-validator` these checks, using the
`ValidatorConfig` JSON decoder with its missing-field policy pinned first.
