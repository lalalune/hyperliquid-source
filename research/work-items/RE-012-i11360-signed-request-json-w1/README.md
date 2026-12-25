# RE-012 #11360: signed-request JSON writer `0x2d3dd50` and loopback `/exchange` POST

- **Component ID:** `node` (`src/hl-node/src/send_signed.rs`, `src/hl-node/src/http_client.rs`), issue #11360 (closing the "Next" item of `RE-012-i11360-https-client`).
- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Static interpretation only:** The captured binary is never executed; `verify.py` interprets `#115` `.text` instructions via `tools/x86_115.py` after authenticating the target SHA-256.

## Findings (`0x2d3dd50..0x2d3df0d`, 445 B)

`0x2d3dd50` serializes the 0x168-byte `SignedRequest` record returned by `0x38d9c60` into JSON in this exact key order:

1. `"signature"` (`+0x100`, via `0x25b6060` -> `0x2dd2fa0`): `{"r":"0x...","s":"0x...","v":<u8>}` where `r` and `s` are little-endian `U256` limbs formatted by `0x2631490` -> `0x2eabb50` (`r8d = 1`, Ethereum quantity hex: `"0x0"` for all-zero, otherwise leading zero bytes and any leading zero nibble stripped).
2. `"vaultAddress"` (`+0x150`, via `0x25979f0` -> `0x26310e0` -> `0x2eabb50` with `r8d = 0`): omitted when absent (`None`); when present, `"0x"` followed by 40 fixed lowercase hex digits.
3. `"action"` (`+0x10`, via `0x25b0d90` -> `0x2bd0ef0`): internally tagged JSON (`{"type":"<wire_name>"}` for unit actions `noop`, `claimRewards`, `agentEnableDexAbstraction`).
4. `"isFrontend"` (`+0x165`, via `0x259ef80`): `bool` omitted when `false` (`0`), emitted as `"isFrontend":true` when `true` (`1`).
5. `"nonce"` (`+0x148`, via `0x2590e90`): decimal `u64`.
6. `"expiresAfter"` (`+0x00/+0x08`, via `0x2e46a30` -> `0x259d570`): omitted when `None`; decimal `u64` when `Some`.

## Verification

- `vectors.tsv`: 10 vectors spanning all 3 unit actions, zero/leading-zero-nibble/high-bit `r`/`s`, `v` boundaries (`0`, `27`, `28`, `255`), `u64::MAX`, optional `vaultAddress`/`isFrontend`/`expiresAfter` combinations, and buffer growth past initial `Vec` capacity (`rallocx` `0x635a7a0`).
- `fdes.tsv`: 23 `#115` `.text` FDEs executed directly as machine code, with body SHA-256 digests and visited instruction counts.
- `controls.json`: 6/6 single-byte patches directly in `#115` `.text` (`0x2d3ddbd`, `0x2d3de19`, `0x2d3de76`, `0x26314e5`, `0x263151c`, `0x2eabb66`), each altering 2–10 output rows.
- `src/hl-node/tests/signed_request_json_115.rs`: replays all 10 `#115` vectors byte-for-byte against `SignedRequest::to_unit_json`, checks hex boundaries, and verifies end-to-end `post_local_exchange` over loopback HTTP (with secp256k1 signer recovery from the received JSON) and loopback HTTPS with `hyper-fork` `url_to_socket_addr` SNI override.

```sh
p=research/work-items/RE-012-i11360-signed-request-json-w1
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
python3 -B -m unittest tests.test_signed_request_json_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test signed_request_json_115 --test send_signed_action --test http_client
```

## Limits

- Only the 3 unit L1 actions (`noop`, `claimRewards`, `agentEnableDexAbstraction`) have reconstructed MessagePack signing bodies; the remaining 69 L1 actions and 21 own-signer arms remain outside scope.
- Only loopback HTTP/HTTPS targets are contacted; live public `/exchange` networking remains disabled. No progress gate or byte window is registered.
