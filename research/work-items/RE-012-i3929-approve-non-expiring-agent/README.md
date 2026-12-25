# RE-012 #3929: `approve-non-expiring-agent`

- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Component: node runtime (`src/hl-node`), command executor case for
  command tag 15 (table index 13).
- Implementation: `src/hl-node/src/approve_agent.rs`, the dispatch arm in
  `src/hl-node/src/main.rs` and `src/hl-node/tests/approve_non_expiring_agent.rs`.
  `src/hl-node/Cargo.toml` and `Cargo.lock` are unchanged (lock SHA-256
  `eea78785b57983f86e1531244f0245951e31f4f890f261228b0bf8f78a4e05b9`, the
  file pinned by
  [RE-012-i3929-rr07-rocksdb-openssl-container](../RE-012-i3929-rr07-rocksdb-openssl-container/README.md)).
- Bounded question: what does the argument-only `approve-non-expiring-agent`
  command build and sign, and what does it print? Can `hl-node` produce the
  same request offline up to the point where the target sends it?

Static reading only. The target was not run. Only keys made inside the tests
(and the test-only key `0x11..11` in `offline.log`) were used. Nothing was
sent. Like the staking commands
([RE-012-i3929-user-signed-cli-commands](../RE-012-i3929-user-signed-cli-commands/README.md)),
the command prints the signed request and exits with code 3 where #115 would
poll its send future (`0x2ae7fd0`).

## Observed in the target

`check.py` re-reads each item below from the authenticated bytes.

1. The table at `0x60411c` sends index 13 (tag 15) to case `0x2ae556d`
   ([RE-012-node115-cli-command-target-table](../RE-012-node115-cli-command-target-table/README.md)).
   The command has no arguments. The parser already declares none.
2. The case loads the wallet through slot `0x64e73d8` (`0x564a410`). It then
   gets the `thread_rng()` handle (slot `0x64e73f0` -> `0x5bb9730`) and calls
   `0x2e22690`. A rebuild matches that FDE as ecdsa 0.16.9
   `SigningKey::<Secp256k1>::random::<ThreadRng>`
   ([RE-001-node115-thread-rng-signing-key](../RE-001-node115-thread-rng-signing-key/README.md)).
   The scalar goes to executor `+0x2d0`, and it is byte-swapped into a
   big-endian 32-byte secret at `+0x3e0`. Slot `0x64e1380` (`0x1588540`) and
   `0x2ac9c40` turn the secret into the agent wallet, whose 20-byte address
   lands at `+0x3c8` and is copied to `+0x220`.
3. One nonce comes from `0x15064f0` (slot `0x64e0a68`). `0x2a8df90`
   allocates 23 bytes: 16 from `0x605d06` (`"publisher valid_"`), then
   `"_forever"` at byte 15, which gives `"publisher valid_forever"`
   (capacity = length = 23).
4. The case writes the request inline (relative to the record at `0xc8(%rsp)`,
   the same offsets as the staking builders). `+0x8` = 1 and `+0x10` hold
   `Some(nonce)`. The action tag at `+0x18` is `0x87` (ApproveAgent, index 1).
   The agent-name String is at `+0x20..+0x38`. The U256 `signatureChainId`
   is at `+0x38..+0x58`. Its limb 0 is `0xa4b1` (42161) when the chain byte
   (`+0x1e8`) is 3 (Mainnet) and `0x66eee` (421614) otherwise
   (`cmp $3; cmove`), and limbs 1..3 are 0. The nonce is at `+0x58`, the
   agent address at `+0x60..+0x74` and the chain byte at `+0x74`. The wallet
   goes to `+0x108`, `vault_address: None` to `+0x110`, and the chain byte
   to `+0x125`. The record goes to the request builder `0x38d9c60`
   (slot `0x64e6c60`).
5. Index 1 is exempt in the `0x79acd0` table (`0x36c3025` returns false), so
   `expires_after` stays `None`. In the `0x79b290` signer table, index 1
   selects arm head `0x36c547d`, which calls `0x43d4ed0` (slot `0x64e8f10`).
   That arm checks the payload chain byte (`+0x54`, else `0x93`), that no
   vault is set (`0x15`), that the payload nonce (`+0x38`) equals the context
   nonce (`0x60`), and that no expiry is set (`0x90`). It then hashes through
   `0x46e2d60`, which calls the standalone ApproveAgent EIP-712 wrapper
   `0x442e610` (type string already in `src/action-wire/src/eip712.rs`).
   The wallet signs the digest through slot `0x64e1390` (`0x1588750`).
6. After the send future resolves, the case prints two lines through
   `std::io::_print` (slot `0x64e0ae8`, `0x5c9b830`). Both use the warning
   template `0x43460d`, `"{} WARN >>> {} @@ {}\n\n"`, with the time format
   `0x605523`. This is the same frame that `print-address` uses
   ([RE-012-i11358-print-address](../RE-012-i11358-print-address/README.md)).
   - template `0x436a37`, `"Publisher wallet:\n{}\n"`, with the agent secret
     at `+0x3e0` and the formatter `0x5bb8420` (slot `0x64e73f8`). That
     formatter is `<[u8; 32] as LowerHex>`: it writes `"0x"` (`0x9400ac`)
     only when `#` is set, then prints each of the 32 bytes as `{:02x}`
     (template `0x459170`, digits `0123456789abcdef` at `0x455d40`). The
     placeholder byte `0xc0` carries no options, so the line holds 64
     lowercase hex digits with no prefix.
   - template `0x432c18`, `"Publisher address:\n{}\n"`, with the agent
     address at `+0x220` and the address Display `0x150d0c0` (slot
     `0x64e0ae0`): `0x` and 40 lowercase hex digits.

## Reconstruction

`approve_agent::run` follows the target's order: it loads the wallet, draws
the agent key, derives the address, takes the nonce and signs. The draw
fills 32 bytes from `rand::thread_rng()` until they form a valid secp256k1
secret key (nonzero and below the order). `build_request` signs
`UserSignedAction { signature_chain_id_le: 42161 | 421614, chain,
ApproveAgent { agent, Some("publisher valid_forever"), nonce } }` with the
existing RFC 6979 wallet signer. The 32 candidate bytes are read from
`/dev/urandom`. Both `expires_after` and `vault_address`
are `None`. `publisher_lines` writes the two warning lines with the same
`LimitedDisplay` frame as `print-address`.

Inferred, not observed:
- The stop line on standard error and exit code 3 stand in for the send.
- #115 prints the two publisher lines only after the send resolves. Here they
  are printed right after the stop line, because nothing is sent and the
  signed request is useless without the agent's key. What the target prints
  for a failed send is not reconstructed.
- #115 draws from rand 0.8.5 `ThreadRng` (ChaCha12, seeded and reseeded by
  the OS). This reconstruction reads the OS generator directly. A direct
  `rand` dependency would change `Cargo.lock`, which the RR-07 packet pins.
  Both sources give uniform bytes, and only the rejection-sampling contract
  of `SigningKey::random` is reproduced. The ThreadRng stream itself is not.

## Checks

```bash
python3 research/work-items/RE-012-i3929-approve-non-expiring-agent/check.py
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --release --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib approve_agent
CARGO_HOME=$(mktemp -d) cargo +1.95.0 test --release --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --test approve_non_expiring_agent
```

`offline.log` keeps the raw output, with one exception: the agent secret
printed by the demo run is redacted. `check.py` checks 1 dispatch entry, 56
instruction anchors, 7 data strings, 10 GOT slots, 2 table entries and 8
exact FDE starts. It also flips 92 single bytes and moves each of the 10
slots, and every one of those changes is reported exactly once.

The tests show that:
- the action is tag `0x87`, index 1, exempt, and named
  `"publisher valid_forever"`;
- Mainnet uses `signatureChainId` 42161 and the other three chains use 421614;
- the digest equals one written out from the wrapper's type string. Domain
  chain ID 1, as the staking commands use, and another agent name are
  controls;
- each signature recovers to the wallet on all four chains, and each arm
  check (nonce, vault, expiry) rejects when broken;
- the draw rejects the zero scalar, an all-`0xff` value and the group order
  n, and keeps n - 1;
- at process level, the printed secret derives the printed agent address,
  the nonce lies within the process clock window, and each run draws a new
  agent. The other chain's ID, `agentName: None` or another agent address
  all recover a different signer;
- a missing key panics before any key is drawn or signature is printed, and
  an extra positional argument exits with code 2. The `user_signed_commands`
  and `cli_and_workspace` suites still pass.

## What the manifest binds

[MANIFEST.sha256](MANIFEST.sha256) binds this packet's files, the handler
`src/hl-node/src/approve_agent.rs` and `src/hl-node/tests/approve_non_expiring_agent.rs`.
`check.py` binds the target digest and reads no source file.

`src/hl-node/src/main.rs` and `src/hl-node/src/lib.rs` are not bound. Almost
every `hl-node` change edits them, so a digest of the whole file went stale for
reasons that have nothing to do with this command. The dispatch arm in `main.rs`
is covered by behaviour instead: the bound test runs the `hl-node` binary and
checks exit code 3, the stop line, the printed secret and agent address, and the
chain that was signed for.
Control: dropping the stop line, or printing another agent address, in the arm
fails that test.
A changed arm that keeps this behaviour is not reported by the manifest.

## Limitations

- Nothing is sent. The HTTPS exchange request body and the reply handling of
  this case are not reconstructed.
- `send-slack-alert` and `change-validator-profile` remain argument-only.
- No byte-window, identity or completion gate is claimed.

## Repository checks run for this change

- `python3 tools/verify_packets.py`: 17,151 manifests verified.
  `python3 tools/byte_window_overlaps.py`: exit 0.
- `make test` (5,985 modules) was stopped after about 46 minutes, at module
  622. Instead, the 243 modules that reference `src/hl-node`, `RE-012-i3929`,
  `verify_packets` or the user-signed commands were run. 225 passed. The 18
  failures do not come from this change:
  - 8 need the unbuilt `work/index/node-115-fde.tsv` (`make index`).
  - 10 fail the same way on clean `origin/main` `161a4685105`: byte-window
    and relocation counts, `test_node115_catalogue`, and a `tools` import
    path.
- `tools/catalogue.py --check` reports `research/catalogue/byte-coverage.json`
  stale on clean `origin/main` as well.
