# RE-012: which wallets may start `run-validator`

- Component ID: `node-runtime` (issue #3927, task RE-012)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: `origin/main` `6f79356643`; no external reference source
- Claim status: observation, re-derived from the target bytes by `verify.py`, except where marked
- Scope included: `0x24b7920..0x24b8a7f` (`node/src/consensus/config.rs`), which checks the validator wallet
  against the state, and the way of its address to the `node_disabler` launch in both startup pollers
- Scope excluded: the callees listed under Limits

## Reproduce

    python3 research/work-items/RE-012-i3927-validator-home-checks/verify.py
    python3 research/work-items/RE-012-i3927-validator-home-checks/startup_panic.py
    (cd src/node-runtime && cargo test --offline --locked --test home_validator)
    (cd src/hl-node && cargo test --offline --locked --test home_node_disabled)

`verify.py` interprets the target bytes with `tools/x86_115.py` and pins instructions with capstone. It never runs
the target. `--save` rewrites `cases.jsonl` and `records.json`; without it, both must come out the same.

## Evidence

All addresses are virtual. `S` is the state, `W` the wallet. The two startup futures call the function at `0x2af0df0`
(in `0x2af0660`) and `0x2cbc3f5` (in `0x2cbbbe0`), only on their `run-validator` arm.

1. Walk the validator profiles at `S+0xe58` (ring or tree, IP at `+0x38`, signer at `+0x3c` of the value). The last
   one in key order whose signer is `W` counts. None: panic at `config.rs:29`.
2. Take the signers of the four main validators of the chain at `S+0xb9a` (`0x46f3fc0`, `0x451d7f0`).
3. Look up the public IP (`0x1562670`). If its text is no IPv4 address, log a warning (`:52`) and go on. If it is
   another address than that of the profile and `W` is no main signer, panic (`:45`).
4. Compute the `node_ips` map (`0x5b2aa70`, which gets `Some(W)`). If `W` has no entry and is no main signer, panic
   (`:61`).

The messages, with `{}` for the arguments:

    CONFIGURATION ERROR: running with wallet that is not a validator, address={}
    CONFIGURATION ERROR: public_ip does not match abci state. public_ip={} abci_node_ip={}
    CONFIGURATION ERROR: validator is not in node_ips: {}
    could not get public ip, not validating against abci state: {} @@ [public_ip: {:?}] @ [abci_node_ip: {:?}]

**The signer of `node_disabler`.** The function leaves the address of `W` at `+0xa0` of its result. `run-validator` puts
it into the startup result with tag 0 (`+0x308`), and `run-non-validator` stores tag 1 there (`0x2af5c1c`, `0x2cc2940`).
Both pollers move these 21 bytes to `+0x9d0`, which the launch reads. So the launch has a signer in `run-validator` and
none in `run-non-validator`. This was an inference in
[RE-012-i3927-node-disabler-votes](../RE-012-i3927-node-disabler-votes/README.md).

**The end of the process after such a panic.** `startup_panic.py` checks the way out, in instructions, relocated slots
and exception tables. It adds the runtime to
[RE-008-node115-panic-exit-paths](../RE-008-node115-panic-exit-paths/README.md), which has the frames above
`0x2af0660` and left the drops open.

1. No frame catches the panic: `0x24b7920`, `0x2af0660`, `0x2aeaef0`, `0x2ae41e0`, `0x2ae1690`, main `0x2cd8370`.
2. The runtime is multi-threaded (`0x2ae16cc`). All ways through the cleanup of `0x2ae1690` drop it (`0x2ae277c`)
   before the unwinding goes on.
3. That drop tells the workers to stop (`0x5cfadf0`), then shuts the blocking pool down with no timeout
   (`0x2abbaf8`), so main waits until each worker has left its poll and each running blocking closure has returned.
   The tasks end there, and with them the 20 s of `tokio_spawn_forever`. Threads outside of the runtime are not awaited.
4. The runtime start of std then makes the exit status 101 (inferred in that packet). The process has no panic hook of
   its own ([RE-008-node115-link-staking-second-write-exits](../RE-008-node115-link-staking-second-write-exits/README.md)),
   so stderr gets the usual report of std.

## Implementation and comparison

`src/node-runtime/src/home_validator.rs` is the rule. `hl-node` applies it in `run-validator` between the restore and the
listeners, with `node_ips` from the existing model of `0x5b2aa70` (`peer_sync/ips.rs`).

`verify.py` runs 480 generated wallets through 406 instructions of the function: rings that wrap and two-level trees,
signers of several validators, main validators of the right and of another chain, 12 malformed public addresses, and
`node_ips` with and without the wallet. The Rust test gets the same address, panic text and warning in all 480.

| Outcome | Cases |
| --- | --- |
| goes on | 246 |
| goes on after the warning | 53 |
| panic at line 29 / 45 / 61 | 138 / 36 / 7 |

Controls: each of nine one-byte patches (field offsets and branch directions) changes outcomes. The test caught an
error of the verifier: it first read the profile IP eight bytes off, and the Rust disagreed.

## Results and limitations

- The callees `0x46f3fc0`, `0x451d7f0`, `0x1562670` and `0x5b2aa70` are stand-ins that return generated values. The
  first two follow
  [RE-015-node115-chain-set-selectors](../RE-015-node115-chain-set-selectors/README.md).
- The panic for `Local` ("invalid chain") is that of `0x46f3fc0`, not run here.
- The way to `+0x9d0` is pinned as instructions in order, with no other direct store to the stack slots between the
  startup call and the launch. Writes of the callees in between are not modelled.
- `hl-node` asks nobody for its public IP, so it always takes the warning branch and never panics at line 45. It also does
  not apply the address replacements of `0x64fdf90` in `node_ips`; only the presence of an entry matters here.
- A `--dry-run`, which has no counterpart in #115, does not apply the rule.
- No byte window is added, and no gate of `node-runtime` changes.
- Whether a blocking closure or a poll of another task can keep the process alive after such a panic is open: that takes
  the closures that run at that time.
- `hl-node` has no task or blocking closure when it checks the wallet, so it ends with 101 at once.
