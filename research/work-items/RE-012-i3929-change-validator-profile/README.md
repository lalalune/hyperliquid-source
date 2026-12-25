# RE-012 #3929: `change-validator-profile`

- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: node runtime (`src/hl-node`), command executor case for
  command tags 0 and 1 (table index 12).
- Implementation: `src/hl-node/src/change_validator_profile.rs`, the dispatch
  arm in `src/hl-node/src/main.rs` and
  `src/hl-node/tests/change_validator_profile.rs`. `src/hl-node/Cargo.toml`
  and `Cargo.lock` are unchanged (lock SHA-256
  `eea78785b57983f86e1531244f0245951e31f4f890f261228b0bf8f78a4e05b9`, pinned
  by [RE-012-i3929-rr07-rocksdb-openssl-container](../RE-012-i3929-rr07-rocksdb-openssl-container/README.md)).
- Bounded question: what does the argument-only `change-validator-profile`
  command read, build and sign? Can `hl-node` produce the same request
  offline, up to the point where the target sends it?

Static reading only. The target was not run. Only keys made inside the tests
(and the test-only key `0x11..11` in `offline.log`) were used. Nothing was
sent. Like the staking commands
([RE-012-i3929-user-signed-cli-commands](../RE-012-i3929-user-signed-cli-commands/README.md)),
the command prints the signed request and exits with code 3 where #115 polls
its send future (`0x2ae7fd0`).

## Observed in the target

`check.py` re-reads each item below from the authenticated bytes.

1. The selector at `0x2ae4586` takes the parent's `+0xc0` qword, subtracts 2
   and selects index 12 on borrow. That qword is the `commission_bps` option
   tag: the case stores it unchanged as the option tag at executor `+0x0`
   (`mov %rax,(%rbx)` at `0x2ae48c2`), with the value from `+0xc8` at `+0x8`.
   So tags 0 and 1 are `commission_bps` `None` and `Some`, and both are this
   command. Table `0x60411c` sends index 12 to case `0x2ae481b`
   ([RE-012-node115-cli-command-target-table](../RE-012-node115-cli-command-target-table/README.md)).
   That packet also lists tag 14 for index 12. This packet does not
   explain tag 14.
2. The case moves the other arguments into the executor: `abci_state_fln`
   (`+0xd0`), `name` (`+0xe8`), `description` (`+0x100`), `node_ip` (tag and
   octets at `+0x118`), `disable_delegations` (`+0x11d`), `signer` (`+0x11e`)
   and `unjailed` (`+0x133`). It then loads the wallet through slot
   `0x64e73d8` (`0x564a410`).
3. `cmpb $0, +0x1e9` tests the `node_ip` tag. If no IP is set, the case jumps
   straight to the nonce (`0x2ae4be2`). **The state file is not opened.**
4. If an IP is set, the case does the following:
   - It loads the state file through slot `0x64e73d0` (`0x564a680`).
   - It looks up the wallet's validator in the map at state `+0xe58`
     (`0x2db0380`). If no entry exists, `unwrap` panics with Location
     `node/src/hl_node.rs:282:107`.
   - It compares the stored IP (`+0x38`) with the new one. If they are equal,
     the checks are skipped.
   - Otherwise it calls the address lookup `0x1562670` (slot `0x64e0b48`).
     [RE-001-node115-crit-msg-state-configure](../RE-001-node115-crit-msg-state-configure/README.md)
     ties that lookup to `hostname -I`, `ifconfig.me`, `api.ipify.org` and
     `icanhazip.com`. The result is parsed through slot `0x64e1f70`
     (`0x1687620`), with `Result::unwrap` at `hl_node.rs:286:55`.
   - It runs `assert_eq!` on the parsed IP and the new IP. A mismatch calls
     `0x2caca58` with the message
     `"node ip to change to must match the machine's public ip: {}"` and
     Location `hl_node.rs:289:25`.
   - It prints `"checking reachability first before changing validator ip
     from {} to {}"` through the warning frame `0x43460d` and `_print`
     (IP Display `0x15b0bf0`).
   - It awaits `0x2ae6d70`. The `check-reachability` case (`0x2ae4e23`)
     awaits the same future.
5. One nonce is taken from `0x15064f0` (slot `0x64e0a68`). The request is
   written inline at `0xd0(%rsp)`, with these fields:

   | Offset | Field |
   | --- | --- |
   | `+0x0`/`+0x8` | `Some(nonce)` |
   | `+0x10` | action tag `0x97` (`CValidatorAction`, index 17) |
   | `+0x18` | `0x8000000000000000`, the `ChangeProfile` niche |
   | `+0x20`/`+0x28` | `commission_bps` |
   | `+0x30` | `name` |
   | `+0x48` | `description` |
   | `+0x60` | `node_ip` |
   | `+0x65` | `disable_delegations` |
   | `+0x66` | `signer` |
   | `+0x7b` | `unjailed` |
   | `+0x100` | wallet |
   | `+0x108` | `vault_address: None` |
   | `+0x11d` | chain byte |

   The record goes to the request builder `0x38d9c60` (slot `0x64e6c60`).
6. Index 17 is not exempt: `0x79acd0[17]` is `0x36c3024`, the `true`
   return, not the `false` return `0x36c3025`. So the builder sets
   `expires_after` to the clock plus 30 s. `0x79b290[17]` is the L1 pad
   `0x36c5382`, so the action is signed on the L1 MessagePack route.

## Reconstruction

`change_validator_profile::run` follows the target's order:

1. It loads the wallet.
2. If `--node-ip` is given, it refuses with exit code 4 and signs nothing.
   That path needs the validator's current IP from the #115 abci state,
   whose Exchange value codecs are not reconstructed (as in
   `check-reachability`). It also needs a public network lookup, which is
   not authorized.
3. Otherwise it takes one nonce and signs
   `NestedAction::CValidator(ChangeProfile { .. })` through
   `NestedAction::signing_digest` with `expires_after = now + 30000` and no
   vault.
4. It prints the stop line and exits with code 3.

The MessagePack body comes from the existing `action-wire` writer
(`changeProfile` with 7 fields). This packet does not compare that writer
with the target again.

Inferred, not observed:
- The stop line on standard error and exit code 3 stand in for the send.
  Exit code 4 and its message stand in for the `--node-ip` path. What #115
  prints after the send, or for a failed send, is not reconstructed.
- Positional `abci_state_fln` is required but is not read without
  `--node-ip`, so a missing path is accepted (steps 3 and 4 above).

## What the manifest binds

[MANIFEST.sha256](MANIFEST.sha256) binds this packet's files, the handler
`src/hl-node/src/change_validator_profile.rs` and `src/hl-node/tests/change_validator_profile.rs`.
`check.py` binds the target digest and reads no source file.

`src/hl-node/src/main.rs` and `src/hl-node/src/lib.rs` are not bound. Almost
every `hl-node` change edits them, so a digest of the whole file went stale for
reasons that have nothing to do with this command. The dispatch arm in `main.rs`
is covered by behaviour instead: the bound test runs the `hl-node` binary and
checks exit code 3 with the signed record on both chains, and exit code 4 with
the `--node-ip` refusal.
Control: exiting 3 instead of 4 on the refusal, or printing the record to
stdout, in the arm fails that test.
A changed arm that keeps this behaviour is not reported by the manifest.

## Checks

```bash
python3 research/work-items/RE-012-i3929-change-validator-profile/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --release --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib change_validator_profile
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --release --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --test change_validator_profile
```

`offline.log` keeps the raw output. Compiler warnings from the build step
were dropped, and only its `Finished` line is kept. `check.py` checks:

- 1 dispatch entry and 58 instruction anchors
- 4 data strings and 3 Locations
- 11 GOT slots and 2 table entries
- 8 exact FDE starts

As a control, it flips 95 single bytes and moves each of the 11 slots. Each
change is reported exactly once. The tests recover the wallet from each
signature over the encoded body on Testnet and Mainnet. A different chain,
expiry, vault, nonce or `unjailed` value recovers a different signer. The
tests also check that bad arguments, a missing key and `--node-ip` all stop
before any signature is made.

`send-slack-alert` (case `0x2ae5cb5`) remains argument-only. Its case passes
`"testing alert: {msg}"` (Location `hl_node.rs:242:13`) to the base log sink
`0x150b310` with zeroed options and then awaits
`tokio::time::sleep(Duration::from_secs_f64(5.0))`. The sink is not mapped,
so that command is not implemented here.
