# RE-012 #11358: `send-signed-action` in `hl-node`, up to the send

- Component ID: node runtime (`src/hl-node`), issue #11358, remaining-work step
  "Implement the subcommands that exit with 3, up to the point where they
  would send".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the listed bytes; inference where marked.
- Scope: the `send-signed-action` case of the command executor, its JSON
  reader and unwrap, the request builder, the nonce source, the exemption
  predicate, the signer's dispatch and L1 route, and the `v` of the wallet
  signer. Excluded: the future that sends (`0x2ae7fd0` polling executor
  `+0x2d0`), the 21 signer arms, the request's wire form, and byte identity of
  any function.

Static reading only. The target was not run. Only keys made inside the tests
were used. Nothing was sent: the reconstruction has no send path for this
command.

## Observed in the target

1. Command tag 5 selects entry 3 of the table at `0x60411c`, case `0x2ae50d4`
   ([`RE-012-node115-cli-command-target-table`](../RE-012-node115-cli-command-target-table/README.md)).
2. The case loads the wallet first (slot `0x64e73d8` to `0x564a410`, into
   executor `+0x238`), then calls `serde_json::from_str` `0x1d77ef0` on the
   action text (pointer `+0x228`, length `+0x230`). That reader calls the
   `Action` reader `0x2bd34f0` (the same one the `DelayedAction` decoder uses
   for its `action` field), gives `Err` as tag `0xe2` in a 0xf0-byte result,
   and rejects anything but whitespace after the value with error code `0x16`
   (trailing characters).
3. `0x2ac9cb0` unwraps the result: tag `0xe2` goes to
   `core::result::unwrap_failed` (slot `0x64df6a0`) with
   `"could not parse action"` (`0x605cd4`, 22 bytes) and the Location
   `node/src/hl_node.rs:214:56` (`0x6447d28`).
4. The argument of the request builder is built on the stack: word 0 is 0
   (`nonce: None`, `0x2ae5184`), the action follows, `+0x100` is the wallet,
   `+0x108` is 0 (`vault_address: None`), `+0x11d` is the executor byte
   `+0x1e8`. The builder is slot `0x64e6c60` to `0x38d9c60`. Its 0x168-byte
   result goes to executor `+0x2d0`, which `0x2ae7fd0` polls (resume state 5)
   and `0x2ac25f0` drops.
5. `0x38d9c60`: `Some(nonce)` (tag 1) is used as given, otherwise the nonce
   comes from slot `0x64e0a68` to `0x15064f0`. If `0x36c3000` returns true,
   `expires_after` is `Some(max(now_ms, 0) + 0x7530)`; otherwise `None`. The
   signer is slot `0x64e8ed0` to `0x36c5350`, called with the action, the
   chain byte in `edx`, the context (expiry, nonce, vault address) and the
   wallet. The result keeps the expiry at `+0/+8`, the action at `+0x10`, the
   0x48-byte signature at `+0x100`, the nonce at `+0x148`, the vault address
   at `+0x150` and a zero state byte at `+0x165`.
6. The nonce source `0x15064f0` uses a LazyLock `AtomicU64` at `0x64efcf0`
   whose initializer `0x150bf10` stores `max(now_ms, 0)`. It takes
   `fetch_add(1)`; if that value plus 300,000 ms (saturating, `0x15065ca`,
   `0x15065d5`) is below the clock, it raises the counter to the clock with a
   compare-exchange loop (`0x150661a`) and takes a second `fetch_add(1)`.
7. `0x36c3000` indexes the 92-entry table `0x79acd0` by `tag - 0x86` (index 20
   below). Entries 1, 11, 29, 34, 40, 48 to 51, 53, 54, 61 to 63, 69, 73, 75 to
   77 and 85 return false; all other entries, MultiSig (52) included, return
   true.
8. `0x36c5350` indexes `0x79b290` the same way. The same 20 indices and 52
   select their own arms (heads listed in `check.py`); the other 71, including
   AgentSendAsset (81), take the pad `0x36c5382`, which calls `0x36aaf10`
   with the chain byte. An arm whose record has byte 0 zero falls back to the
   pad (`0x36c562c`). This answers the open question of
   [`RE-005-node115-rmp-signable-caller-tags`](../RE-005-node115-rmp-signable-caller-tags/README.md):
   grand_b is reached through slot `0x64e8ed0` from `0x38d9e07`.
9. `0x36aaf10` calls the connection-ID serializer `0x36aa9a0`, the `Agent`
   digest `0x46e1cb0`, and the wallet signer slot `0x64e1390` to `0x1588750`
   on that digest. `0x1588750` calls `0x15f7d90` for a recoverable signature
   and stores `v = recovery id + 0x1b` (`0x1588861`) at `+0x40`.

`check.py` checks the dispatch entry, 52 instruction anchors (with the target
of each operand), 8 relocation slots, 3 data items, both 92-entry tables and
10 FDE starts. Each of 266 one-byte changes and 8 moved slots is reported
exactly once.

## Inferences

- The executor byte `+0x1e8` is the chain: it is passed where `0x36aa9a0`
  selects source `"a"` for 3 and `"b"` otherwise, which is the order
  `Local, Sandbox, Testnet, Mainnet` of `action_wire::eip712::ChainSelector`.
  Its store at `0x2ae44ce` from the config word `+0xa0` is not traced to the
  `--chain` parser.
- `0x15f7d90` is k256's recoverable prehash signing (RFC 6979, low `s`). The
  vendored libsecp256k1 signs the same way, so a signature from `hl-node`
  should equal the target's for the same key and digest. Only recovery is
  tested here, not byte equality with a target signature.
- The exempt set equals the 20 user-signed variants of `action_wire`
  (`SigningRoute::User`). The test checks this against the table.

## In `hl-node`

- `src/hl-node/src/send_signed.rs`: the nonce source with the window, the
  exemption and expiry, the arm set of the signer, the parse with the target's
  panic text, the L1 signature (digest from `action_wire::rmp_signable`, `v`
  = id + 27), the request record and the stop line.
- `src/hl-node/src/wallet.rs`: `load_signing_key` keeps the key;
  `load_wallet` and `print-address` are unchanged.
- `src/hl-node/src/main.rs`: `send-signed-action` loads the wallet, reads the
  action, takes a nonce and the clock, signs when it can, prints one line on
  standard error and exits with 3. It sends nothing.
- `src/hl-node/Cargo.toml`: the `recovery` feature of the vendored
  `secp256k1`, already enabled in the same build by `node115-consensus`.

The MessagePack body is built only for the three unit actions (Noop,
ClaimRewards, AgentEnableDexAbstraction), which go through the unit serializer
`0x2610750`. Their bodies and the `Agent` digests for cases 0 and 3 equal the
rows of [`RE-005-node115-action-named-wire`](../RE-005-node115-action-named-wire/README.md)
(`named.tsv`, digests observed at the target's recovery boundary). Other L1
actions stop with "its MessagePack body is not built from JSON"; the 21 arm
actions stop with "its signer arm in 0x36c5350 is not reconstructed".

## Limits

- No byte comparison of any function. No byte window is registered.
- The request is not serialized and not sent. Where the target polls the send
  future, `hl-node` prints the action, signer, nonce, expiry and signature and
  exits with 3.
- JSON to MessagePack for the other 69 L1 actions, and the 21 signer arms
  (user-signed EIP-712 signatures and MultiSig), are not reconstructed.

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors and tables. The unit tests
check the nonce window (inside, at the edge, stale, saturating), the
exemption and arm sets against the two tables, the unit bodies and six
`named.tsv` digests, signatures that recover to the wallet through
`action_wire`'s recovery on all four chains with nonce, expiry, vault, chain
and body controls, and that every other action stops unsigned. The process
tests run `hl-node send-signed-action` with test keys on four chains, check
the nonce and expiry against the clock and recover the signer from the
printed signature, and check the order of the panics (wallet before action)
and the parse errors.

Runtime logs: [`offline.log`](offline.log).

```
python3 research/work-items/RE-012-i11358-send-signed-action/check.py
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib send_signed
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test send_signed_action
```

Next question: what the arm helpers behind slots `0x64e8ed8` and following
build for the user-signed actions, and how JSON reaches the MessagePack body
of the other L1 actions (the writer crate's `Serialize` with the map flag set).
