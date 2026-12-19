# RE-012 #11358: `print-address` in `hl-node`

- Component ID: node runtime (`src/hl-node`), issue #11358, remaining-work step
  "Implement the subcommands that exit with 3".
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Claim status: observation for the listed bytes; inference where marked.
- Scope: the `print-address` case of the command executor, the wallet loader it
  calls, the key parser and the address derivation under it. Excluded: the
  other subcommands, the executor's common completion path after the case, the
  initializer of the program label, and byte identity of any function.

Static reading only. The target was not run. No key other than generated test
keys was used.

## Observed in the target

1. Command tag 9 (`print-address`) selects table entry 7 at `0x60411c`, case
   `0x2ae5286` ([`RE-012-node115-cli-command-target-table`](../RE-012-node115-cli-command-target-table/README.md)).
2. The case reads the clock (slot `0x64e0990` to `0x1629690`) and builds a
   `DelayedFormat` with `"%Y-%m-%dT%H:%M:%S%.3fZ"` (`0x605523`, 0x16 bytes). It
   takes the program label from `0x15609d0` (slot `0x64e11d0`).
3. It passes the three words of `--key` (`[r15]`, `[r15+0x10]`) to the wallet
   loader `0x564a410` (slot `0x64e73d8`,
   [`RE-012-node115-wallet-key-loader`](../RE-012-node115-wallet-key-loader/README.md)),
   then copies the 20 bytes at wallet `+0x80` (`0x2ae533d`, `0x2ae534a`).
4. The message is `format_args!("{}", address)` (template `0x43b857`). The
   formatter `0x4301af0` goes through `0x150d0c0` (slot `0x64e0ae0`) to
   `<H160 as Debug>::fmt` `0x5bb78a0` (slot `0x64e0b78`): `0x` and 40 lowercase
   digits. The message is wrapped in the 10,000-byte `LimitedDisplay`
   (`0x2600610`, `0x2710` at `0x2600619`).
5. The three arguments go to `std::io::_print` (`0x5c9b830`, slot `0x64e0ae8`)
   with template `0x43460d`, `"{} WARN >>> {} @@ {}\n\n"`. The output is one line
   on standard output followed by an empty line.
6. Then 32 zero bytes are written over the start of the wallet
   (`0x2ae53dc`..`0x2ae53fb`), the offset string of the `DelayedFormat` at
   `[rsp+0x380]` is freed if it has a capacity, and the case joins the common
   path (`0x2ae5e02`, `0x2ae5e0a`).
7. The loader panics with `no wallet key provided` (no `--key`),
   `could not parse wallet key` (Debug vtable `0x64aada0`, whose `fmt` is
   `0x5c4d9b0`) and `invalid wallet key`.
8. `<H256 as FromStr>::from_str` (`0x5bb89f0`) drops one leading `0x` when the
   text has at least two bytes (`cmp ecx, 0x7830`), reads 32 bytes with
   `FromHexIter::next` (`0x5c4dab0`), maps a missing byte and anything after
   the 32nd (`cmp [rsp], 3`) to `InvalidHexLength` (tag 1).
9. `FromHexIter::next` accepts `A-F`, `a-f`, `0-9`, skips tab, LF, CR and space
   (mask `0x100002600` at `0x5c4dbdf`), gives `InvalidHexCharacter(char, byte
   index)` (tag 0, index at `+8`) for anything else, and `InvalidHexLength` for
   an odd digit count at the end (`0x5c4dd2d`).
10. `0x5c4d9b0` prints tag 1 as `Invalid input length` (`0x944e04`, 20 bytes)
    and tag 0 through `"Invalid character '{}' at position {}"` (`0x446157`).
11. The address derivation `0x16a22e0` asks k256 for the uncompressed point
    (`edx = 0`, slot `0x64e2190` to `0x2f33ed0`), requires tag 4, hashes the 64
    bytes after it with tiny-keccak Keccak (rate `0x88`, padding byte 1; update
    `0x5cda910`, finalize `0x5cdad40`) and keeps digest bytes 12..32. Its panic
    texts are `invalid tag` and `raw public key must be 64 bytes`.

`check.py` checks the dispatch entry, 54 instruction anchors (with the target of
each RIP-relative operand), 14 relocation slots, 12 data items and 8 FDE starts.
Each of 94 one-byte changes and 14 moved slots is reported exactly once.

## Inferences

- The loader is ethers' `LocalWallet` from a k256 `SigningKey`
  (`RE-012-node115-wallet-key-loader`). Its key parser `0x15ae7f0` is not read
  here. A k256 secret key is valid from 1 to n-1, as in libsecp256k1, so the
  vendored `secp256k1` crate accepts the same keys and gives the same point.
- The label of `0x15609d0` is the file name of the executable, as in
  `net-utils`. Its initializer is not recovered
  ([`startup-label`](../RE-001-node115-utils-two-word-fastpath/startup-label/README.md)).
- After the case the executor returns success. The common path at `0x2ae5e02`
  is not traced, so the exit status 0 is assumed.
- The zeroing in point 6 is the zeroizing drop of the signing key.

## In `hl-node`

- `src/hl-node/src/wallet.rs`: `parse_h256` with the `rustc_hex` iterator and its
  error texts, `secret_key_to_address`, `load_wallet` with the three panic
  messages, the H160 Debug text and the warning line.
- `src/hl-node/src/main.rs`: `print-address` loads the wallet from `--key` and
  prints the line. It no longer exits with 3.
- `src/hl-node/Cargo.toml`: direct dependency on the vendored
  `secp256k1 0.29.0`, already in the lock through `node115-consensus`.
  `Cargo.lock` gains only that edge.

## Limits

- No byte comparison of any function. No byte window is registered.
- Only the address of the wallet is used. Signing (`send-signed-action`) and the
  other key commands still exit with 3.
- The panic is raised on the main thread of `hl-node`. Which thread of the
  target panics, and the exact panic header, are not compared.

## Evidence

Change types: non-ui

Proof of change: `check.py` checks the anchors. The unit tests check known
addresses (key 1 gives `0x7e5f4552091a69125d5dfcb7b8c2659029395bdf`), the
prefix, case, whitespace, length and character rules of the parser with their
Debug texts, the keys 0 and n, and the line. The process tests run `hl-node
print-address` with generated keys on three chains and four bad keys.

Runtime logs: [`offline.log`](offline.log).

```
python3 research/work-items/RE-012-i11358-print-address/check.py
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib wallet
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test print_address
```

Next question: what `0x2ae50d4` (`send-signed-action`) builds from the wallet
and the action JSON before it would send.
