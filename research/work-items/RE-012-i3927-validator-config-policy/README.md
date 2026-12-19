# RE-012: the #115 node_config.json field policy, and `hl-node run-validator` running the validator-only block

- Component ID: `node-runtime` (issue #3927, task RE-012). This implements the next step that
  [RE-012-i3927-poller-mode-partition](../RE-012-i3927-poller-mode-partition/README.md) named: give
  `hl-node run-validator` the node_config.json load, the wallet key check and the Mainnet write-flag assertion,
  with the missing-field policy of the `ValidatorConfig` decoder pinned first.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: `origin/main` `3e74b79387`. Reused public source: `impl-serde` 0.4.0 (MIT OR Apache-2.0), already
  vendored at `src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0` (`.cargo_vcs_info.json` sha1
  `7a9cc3b03c5311c24623c66fe8a750903cf34484`). Nothing was downloaded.
- Claim status: observation for everything `verify.py` re-derives from the pinned ELF. Inference where marked.
- Scope included: the serde_json visitor of `struct ValidatorConfig` (`0x52633c0..0x526421c`), the key's string
  reader `0x525f7d0` and hex visitor `0x4ef71b0..0x4ef72b8`, the path and assertion literals, and the Rust model in
  `src/hl-node/src/validator_config.rs` wired into `src/hl-node/src/main.rs`. Scope excluded: the MessagePack path of
  `read_from_file` (never taken: the file name ends in `.json`), later reloads of the tracker, and what the
  validator does with `sentry_ips`. No byte window and no gate change.

## Evidence

All addresses are ELF virtual addresses. `verify.py` decodes the FDEs with Capstone (FDE extents from
`tools/fde_extents.py`).

**Fields.** The name block at `0x92046a` is `key`, `sentry_ips`, `struct ValidatorConfig with 2 elements`.

- `missing field` (template `0x4325c4`) is referenced once in the visitor, at `0x5263e5e`, with the name pointer
  `0x92046a` and length 3. So `key` is required. No missing-field report names `sentry_ips`.
- `duplicate field` (template `0x43351a`) is referenced twice, for `key` (length 3) and `sentry_ips` (length 10).
- No instruction in the visitor refers to either `unknown field` template in the binary. Unknown keys are skipped
  (serde's derive without `deny_unknown_fields`, inference).
- When `sentry_ips` was absent, its capacity word holds `i64::MIN`. At `0x5263871..0x526388e`,
  `cmp r15, rcx; cmove r15, 0; cmove r13, 1; cmove rbx, 0` turn it into capacity 0, pointer 1, length 0:
  `Vec::<Ipv4Addr>::new()` (alignment 1). That is `#[serde(default)]`. The MessagePack decoder `0x4951b60`, matched by
  RE-008-i3926-sentry-ips-595a600, was built from the same `#[serde(default)]` field.
- The 37-byte `SentryIps can only have at most 2 IPs` (`0x937be8`) is loaded at `0x52636c5` and `0x5263dcb`, once
  in the map path and once in the sequence path, after a `cmp rax, 3` length test.

**Key.** `0x525f7d0` accepts only a JSON string (`cmp r8, 0x22`) and calls `0x4ef71b0`. That visitor compares the
first word with `0x7830` (lowercase `0x`) and drops it, requires exactly twice the 32-byte slice length after it, and
calls `from_hex_raw` through GOT `0x64e0bd0` with the stripped flag. This is `impl-serde` 0.4's
`deserialize_check_len` with `ExpectedLen::Exact`, which the Rust model uses unchanged. So `0X` is not a prefix,
the length counts whitespace (which `from_hex_raw` skips), and a byte array is rejected.

**Literals the model repeats.** The tracker path is `{cham_dir}` followed by `/hyperliquid_data/node_config.json`
(template `0x4415b4`). The assertion at `0x2aee5d9` passes the 180 bytes at `0x605ea0`. `verify.py` reads
`WRITE_ASSERTION` from the Rust source and requires it to equal those bytes, and checks the path template and sentry
message strings in the source.

The other inputs come from earlier packets and are not re-derived here: the order and messages of the three panics
(`hl_node.rs:444:43`, `:446:56`, `:453:17`) and the 64-case assertion table are in
RE-012-i3927-poller-mode-partition. The key error text `invalid key` (`0x1588690`) comes from
RE-012-node115-wallet-key-loader. The five keys of static `0x64fdbb0` come from RE-015-node115-chain-set-selectors, as
`l1_shared::chain_ext::GATED_TAG3_ADDRESSES`. `node_config.json` is read from `{cham_dir}`, which STATIC_CONFIG takes
from `{HOME}/cham` or `{HOME}/hl` (`global_constants::STATIC_CONFIG`).

## Reproduce

```sh
python3 research/work-items/RE-012-i3927-validator-config-policy/verify.py          # check (about 2 s)
python3 research/work-items/RE-012-i3927-validator-config-policy/verify.py --write  # regenerate records.json
(cd research/work-items/RE-012-i3927-validator-config-policy && sha256sum -c MANIFEST.sha256)
cd src/hl-node && export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
cargo test --offline --locked --lib validator_config
cargo test --offline --locked --test validator_node_config
```

Python 3.12.3, capstone 5.0.7, rustc 1.95.0. The binary is only read; it is never executed.

The verifier rejects five corrupted copies (reasons in `records.json`): the missing-field name length 3 changed to
10 (as if `sentry_ips` were required), the prefix word `0x7830` changed to `0x5830` (`0X`), the default pointer 1
changed to 4, the sentry message length `0x25` changed to `0x24`, and one byte of the assertion text changed.

## Implementation and comparison

`src/hl-node/src/validator_config.rs` (MIT, independently written apart from the `impl-serde` call):

- `ValidatorConfig { key: Key, #[serde(default)] sentry_ips: SentryIps }`. `Key` decodes through `impl-serde`.
  `SentryIps` is `try_from = "Vec<Ipv4Addr>"` with the 37-byte message.
- `load_node_config`: the whole-second modification time first (`node115_base::time::modified_time`), then the
  `read_from_file` steps: `missing file: {path}` when the path is not a file, and
  `serde_json::from_str: {path}: {err}` for a decode error. The error's Debug is its message, as the `anyhow::Error`
  passed to `unwrap_failed` prints it.
- `validator_startup` panics with `failed to load node config: …` and `invalid validator wallet key: invalid key`.
  On Mainnet, for an address outside `GATED_TAG3_ADDRESSES`, it panics with the 180-byte assertion text when any of
  the five writers or a `--write-user-clearinghouse-states` value is given.
- `main.rs` runs it first for `run-validator`, in every run path (`--dry-run`, `--http-bind`, ordinary launch), before
  the gossip configuration loads, as the poller runs the block before the startup future. `run-non-validator` does
  not call it.

Inference: the five assertion inputs are the `--write-trades`, `--write-fills`, `--write-raw-book-diffs`,
`--write-order-statuses` and `--write-misc-events` switches, and the Option is `--write-user-clearinghouse-states`.
The assertion names the fields `write_trades` and so on. structopt names a long option after its field in
kebab case. The poller bytes `+0x60..+0x64` were not traced back to the CLI reader.

Tests (all pass, output in [offline.log](offline.log)):

- Unit, 6 tests: the 64-case table (one pass, 63 panics, as the interpreter found at `0x2aeba5f`); exemption only on
  Mainnet and for exactly the five keys; JSON policy (missing `key`, default `sentry_ips`, both duplicates, the
  sentry limit in the map and sequence forms, unknown keys skipped, `invalid length 0, expected struct
  ValidatorConfig with 2 elements`); and the fixed-hash key (optional `0x`, no `0X`, exact length, `invalid hex
  character: g, at 65`, whitespace, no array).
- Binary, `tests/validator_node_config.rs`, 3 tests: each panic through the compiled `hl-node` (exit 101, nothing
  printed after it, even with a broken gossip override present). `{HOME}/cham` is used before `{HOME}/hl`. Each of the
  six assertion inputs stops a Mainnet validator, but not a Testnet validator or a Mainnet non-validator. The hip3,
  system-actions and reader switches pass.
- Three existing binary tests that start `run-validator` (`cli_and_workspace`, `gossip_override`, `offline_run`) now
  write a `node_config.json` under their temporary `HOME`.

## Results and limitations

- Met: the decoder's field policy is pinned from #115, and `hl-node run-validator` has the three checks, tested
  through the binary.
- The panic is a Rust panic in our binary (exit status 101). The status of the #115 process was not observed,
  because the target is never run.
- The "last load failed" warning is not modelled. The constructor stores `None` at tracker `+0x68`, so it cannot
  fire at startup.
- The 0x78-byte signing key from `0x15ae7f0` is used only for the address here. Its later uses (signing, the
  validator services) are not wired.
- `sentry_ips` is decoded and kept, but not used.
- No byte comparison, no window, no gate change.

Next question: which consumer reads `ValidatorConfig.sentry_ips` (tracker `+0x18..+0x30`) after startup, and does it
start or limit a connection?
