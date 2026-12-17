# RE-012 node 115 wallet key loader (hl_node.rs:493-494)

Target: Linux x86-64 node 115 `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component: node runtime (issue 3927). Static analysis and compilation only; the captured node is never executed.

## Result

Three complete FDEs are equal to rustc 1.95.0 functions compiled from `probe/` outside their relocation fields, and every field resolves to the expected target (`records.json`, `offline.log`):

| FDE | Bytes | Compared code bytes | Component | What it is |
|---|---|---|---|---|
| `0x564a410` | 614 | 538/538 | node-runtime | `fn(Option<String>) -> Wallet`, Locations `node/src/hl_node.rs` 493:21, 493:62, 494:10 |
| `0x1588540` | 336 | 320/320 | foundation | `fn(&H256) -> anyhow::Result<Wallet>` (owning crate not identified) |
| `0x1588690` | 181 | 149/149 | foundation | its `map_err` closure `|_| anyhow!("invalid key")` |

1,131 bytes in all, 1,007 compared code bytes, 31 resolved operands. Each of the 1,007 compared bytes, flipped by one bit, is rejected. None of the three starts was in the byte registry before this packet (checked with `tools/byte_progress.load_registry` on main `931325e41`); all three are newly registered. Node-runtime credit is 614 bytes; the other 517 bytes are registered under `foundation` because the helper is not in the node crate.

## Observations (from the binary)

- `0x564a410` reads word 0 of its by-reference `Option<String>` argument and branches on `neg`/`jo` (capacity `0x8000000000000000` is the `None` niche) to `option::expect_failed("no wallet key provided")`.
- It calls GOT slot `0x64ebca8 -> 0x5bb89f0`, already registered as primitive-types 0.12.2 `<H256 as FromStr>::from_str`, with the string pointer and length. A tag byte of 1 goes to `result::unwrap_failed("could not parse wallet key")` with Debug vtable `0x64aada0`.
- The 32 parsed bytes go to `0x15ae7f0` (direct call), which returns a dword tag, then 0x78 bytes or two error words. The error path calls `0x1588690`, which calls `0x14cbe40` with `"invalid key"` (11 bytes at `0x46845b`; `0x14cbe40` captures a backtrace and builds the error, the `anyhow::Error::msg` shape), then frees the `Option<Box<dyn Error>>` it was given (`_rjem_sdallocx` with a log2 alignment flag). The result goes to `unwrap_failed("invalid wallet key")` with vtable `0x64aad60`; its landing pad drops it through `vtable[0]`, as `anyhow::Error` is dropped.
- On success it calls GOT slot `0x64e1388 -> 0x16a22e0` with a pointer 0x20 bytes into the 0x78-byte value and a 20-byte output. It then writes the 0x78 bytes at `+0`, the constant 1 at `+0x78` and the 20 bytes at `+0x80` of the 0x98-byte return value, and frees the string (`_rjem_sdallocx`, flag 0).
- If `0x16a22e0` unwinds, a landing pad stores 32 zero bytes over the first 32 bytes of the 0x78-byte value.
- `0x1588540` has the same sequence without the string, and returns `Result` with tag word 0. The same calls to `0x15ae7f0`, `0x64e1388` and `0x1588690` also appear inlined in the bodies at `0x2a45950`, `0x2aeaef0` and `0x2cb6500`.

## Inferences

- This is the ethers-style `LocalWallet` construction: `SigningKey::from_bytes` (k256: 32-byte secret scalar plus 0x58-byte verifying key = 0x78 bytes, zeroized on drop), `secret_key_to_address` -> `public_key_to_address(verifying_key)` returning a 20-byte address, and `Wallet { signer, address, chain_id: 1 }`. The crate names (ethers-signers, ethers-core, k256) are inferred from layout and call shape; only primitive-types is bound by an existing window.
- Reconstructed node source (`probe/node/src/hl_node.rs`): `let key = key.expect(..); let key = H256::from_str(&key).expect(..); wallet_from_key(&key).expect(..)`. The string must live to the end of the function (control 4).
- Reconstructed helper (`probe/base/src/lib.rs`): `let signer = from_bytes(&key.0).map_err(|_| anyhow!("invalid key"))?; Ok(signer.into())`.

## Build shape that decides the bytes (controls.py)

`controls.py` rebuilds the probe with one change each; the results are in `offline.log`:

1. The address helper must be able to unwind. If it cannot, LLVM writes the address straight into the return slot and `0x564a410`/`0x1588540` differ (607/263 bytes).
2. The key parser must be a direct call to a non-exported function. Calling the generic parser straight from the base crate changes both functions (702/455 bytes).
3. `anyhow::Error::msg::<&str>` needs a second caller whose message has a different length, or its length argument is folded and the closure differs (176 bytes).
4. Dropping the key string at the end of the parse statement moves the free and changes `0x564a410` (613 bytes).

`From<SigningKey> for Wallet` and `secret_key_to_address` sit in a separate crate (`probe/ecore`), so they are not MIR-inlined, as for the real upstream crates.

## Not reconstructed (unknowns)

- `0x15ae7f0` (522 B, key parser), `0x16a22e0` (426 B, address derivation) and `0x158aa60` (signature-error drop glue, registered by another packet as unattributed) are opaque stubs in `probe/`. They are bound only by address, and their bodies are not compared or credited.
- The crate that owns `0x1588540`/`0x1588690` and the caller of `0x564a410` are not identified here (RE-012-node115-cli-key-helper-gates traces the caller that passes the copied three-word value).
- Location line and column are compiler data, not code; the target's values are recorded in `records.json`.

## Reproduce

```
bash research/work-items/RE-012-node115-wallet-key-loader/build.sh work/wkl-a
python3 research/work-items/RE-012-node115-wallet-key-loader/rebuild.py --objects work/wkl-a --check
python3 research/work-items/RE-012-node115-wallet-key-loader/controls.py work/wkl-c
python3 -m pytest -q tests/test_node_runtime_wallet_key_loader_115.py
```

`rebuild.py --check` without `--objects` re-verifies the committed `compiled.json` against the target without compiling. The build needs rustc 1.95.0, the vendored anyhow 1.0.86 copy in `src/node115-base/vendor`, and the tikv-jemallocator 0.6.0 sources in the cargo cache, as for RE-012-node115-visor-state-save-thread.
