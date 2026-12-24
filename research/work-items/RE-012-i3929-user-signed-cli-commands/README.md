# RE-012 #3929: `delegate`, `staking-deposit` and `staking-withdrawal`

- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: node runtime (`src/hl-node`), command executor cases for
  command tags 6, 7 and 8.
- Implementation: `src/hl-node/src/user_signed_cli.rs`, the dispatch arm in
  `src/hl-node/src/main.rs`, and `src/hl-node/tests/user_signed_commands.rs`.
- Bounded question: which action, nonce, chain ID and signer arm do the three
  argument-only staking commands use? Can `hl-node` produce the same signed
  request offline up to the point where the target sends it?

Static reading only. The target was not run. Only keys made inside the tests
were used. Nothing was sent: like `send-signed-action`
([RE-012-i11358-send-signed-action](../RE-012-i11358-send-signed-action/README.md)),
the command prints the signed request and exits with code 3 where #115 would
poll its send future (`0x2ae7fd0`).

## Observed in the target

`check.py` re-reads each item below from the authenticated bytes.

1. The table at `0x60411c` sends indices 4, 5 and 6 (tags 6, 7, 8) to cases
   `0x2ae4731` (delegate), `0x2ae54b2` (staking-deposit) and `0x2ae5b13`
   (staking-withdrawal)
   ([RE-012-node115-cli-command-target-table](../RE-012-node115-cli-command-target-table/README.md)).
2. Each case first loads the wallet through slot `0x64e73d8` (`0x564a410`).
   It then calls a builder with the executor chain byte (`+0x1e8`, `esi`), its
   arguments and the wallet:
   - delegate: slot `0x64e73e0` to `0x5a70d60`. The arguments are the 20-byte
     validator (executor `+0xd0`/`+0xe0`, copied to the stack and passed by
     pointer in `rdx`), wei (`+0xc8`, `rcx`), the undelegate byte (`+0xe4`,
     `r8`) and the wallet (`r9`).
   - staking-deposit: slot `0x64e73e8` to `0x5a70c20`, with wei (`+0xc8`,
     `rdx`) and the wallet (`rcx`).
   - staking-withdrawal: slot `0x64e7400` to `0x5a70cc0`, with the same
     arguments.
   Each case moves the 0x168-byte result to `+0x2b8` and polls it, as the
   `send-signed-action` case does.
3. All three builders take one nonce from `0x15064f0` (slot `0x64e0a68`). They
   store it twice: as the request's `Some(nonce)` (`+0x8` = 1, `+0x10`) and as
   the action's `nonce` field (`+0x48`). The action tag at `+0x18` is `0xc4`
   (CDeposit, index 62), `0xc3` (CWithdraw, 61) or `0xa8` (TokenDelegate,
   34). `+0x20..+0x40` holds the U256 `signatureChainId` with limb 0 = 1 and
   limbs 1..3 = 0, and wei sits at `+0x40`. The chain byte goes into the action
   (`+0x50`, or `+0x64` for TokenDelegate) and into the request (`+0x125`).
   The wallet goes to `+0x108`, and `vault_address: None` to `+0x110`.
   TokenDelegate puts the validator at `+0x50..+0x64` and `isUndelegate` at
   `+0x65`. The record goes to the request builder `0x38d9c60` (slot
   `0x64e6c60`).
4. The three indices are exempt in the `0x79acd0` table, so `expires_after`
   stays `None`. In the `0x79b290` signer table they select arm heads
   `0x36c539d`, `0x36c53bd` and `0x36c55ba`, which call `0x44fd230`,
   `0x44fe3f0` and `0x43d65a0` with the payload at action `+8`.
5. Each arm checks, in order:
   - the payload chain byte (`+0x30`, `+0x44` for TokenDelegate) equals the
     chain argument (else `0x93`);
   - no vault is set (`0x15`);
   - the payload nonce (`+0x28`) equals the context nonce (`0x60`);
   - no expiry is set (`0x90`).
   It then hashes through `0x46e3ae0`/`0x46e41a0`/`0x46e2b20`. These call the
   standalone EIP-712 wrappers `0x442e980` (CDeposit), `0x4435b50`
   (CWithdraw) and `0x4434a00` (TokenDelegate), which are already listed with
   their type strings in `src/action-wire/src/eip712.rs`. The wallet signs the
   digest through slot `0x64e1390` (`0x1588750`). A failed check returns None,
   and `0x36c5350` then falls back to the L1 pad (`0x36c562c`). The builders
   never reach that fallback, because each one copies the request's chain byte
   and nonce into the action and leaves vault and expiry empty.

## Reconstruction

`user_signed_cli::build_request` builds `UserSignedAction { signature_chain_id_le: 1,
chain, action }` with the one nonce. It signs `signing_digest(None)` with the
existing RFC 6979 wallet signer and returns a request with `expires_after`
and `vault_address` both `None`. The arguments come from the existing
`#115`-grounded parser: positional `validator wei` or `wei`, plus
`--undelegate`. The parser validates them with `0x56544b0` and `0x5654942`
before any case runs.

Inferred, not observed: the printed stop line and exit code 3 are this
reconstruction's offline stand-in for the send. The text #115 prints after
sending is not reconstructed.

## Checks

```bash
python3 research/work-items/RE-012-i3929-user-signed-cli-commands/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --release --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib --test user_signed_commands
```

`offline.log` keeps the raw output. `check.py` checks the dispatch entries,
104 instruction anchors, 11 GOT slots, 6 table entries and 11 exact FDE starts.
It also flips 137 single bytes and moves each of the 11 slots, and every one
of those changes is reported exactly once.

The tests show that:
- the builders' tags are `0xa8`/`0xc4`/`0xc3`;
- each digest equals one written out from the wrapper type string with domain
  chain ID 1, and chain ID 2 is a control;
- each signature recovers to the wallet on all four chains;
- each arm check (nonce, vault, expiry, chain) rejects when broken;
- flipping `isUndelegate` or the chain recovers another address;
- invalid wei or validator values exit 2 before signing, and a missing key
  fails before any signature exists;
- in the process-level test, the printed nonce lies within the process clock
  window.

## Limitations

- Nothing is sent. The HTTPS exchange request body and the reply handling of
  these three cases are not reconstructed.
- `approve-non-expiring-agent`, `send-slack-alert` and
  `change-validator-profile` remain argument-only.
- No byte-window, identity or completion gate is claimed.
