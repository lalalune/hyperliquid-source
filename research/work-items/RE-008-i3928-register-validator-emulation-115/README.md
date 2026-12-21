# RE-008 #3928: Offline #115 Emulation & Rust Reconstruction of `register_validator` (`0x36c8a10`) + `retire_signer` (`0x3c36ba0`)

- **Component ID**: `staking` (issue `#3928`), crate `src/node115-staking`
  - New module: [`src/node115-staking/src/register_validator.rs`](../../../src/node115-staking/src/register_validator.rs)
  - Updated: [`src/node115-staking/src/lib.rs`](../../../src/node115-staking/src/lib.rs), [`src/node115-staking/src/validator_lifecycle.rs`](../../../src/node115-staking/src/validator_lifecycle.rs) (`retire_signer_with_history`), [`src/node115-staking/src/snapshot/history.rs`](../../../src/node115-staking/src/snapshot/history.rs) (`pub fn latest_round`)
  - Cross-check test: [`src/node115-staking/tests/register_validator_emulation_115.rs`](../../../src/node115-staking/tests/register_validator_emulation_115.rs)
- **Target release & full SHA-256**: Linux x86-64 node `#115`, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Base commit**: `origin/main` `7fc43b933f`. Independently authored (`#![forbid(unsafe_code)]`, 0 new external crates); no unlicensed reference code was used. The captured binary is read only and never executed.
- **Claim status**:
  - **Observations**: `.eh_frame` FDE bounds (38/38), `R_X86_64_RELATIVE` GOT slots (13/13), `.rodata` string literal `"VALIDATOR_JOIN"` (`0x79db22` via `0x6468c70`), `0x46ef710` action-error display arms and texts (5/5), exact executed instruction counts (`389/429` in `0x36c8a10`, `394/460` in `0x3c36ba0`), all 63 vector outcomes in `vectors.jsonl`, and all 14 surgical ELF mutation controls are directly observed from `#115` ELF bytes interpreted through `tools/x86_115.py`.
  - **Inferences**: Domain field names (`allowlist`, `validator_to_state`, `hot_user`, `cold_user`, `validator_key`, `nonce`, `stakes`, `retired_signers`, `jailed_signers`, `StakeHistory`) follow `RE-010-node115-dispatch-arm-emulation`, `RE-008-i3928-lifecycle-body-emulation`, and the `#115` error-display strings at `0x46ef710`.
  - **Exclusions / limitations**: Unwind landing pads (`_Unwind_Resume`, OOM aborts), `0x46e1cb0` unreachable `Eip712Error` branch on valid UTF-8 `"a"`/`"b"`, and C `libsecp256k1` internals (`0x632b660`, `0x632b7b0`, `0x632b480`, which use FS-segment stack canaries `0x64` outside `tools/x86_115.py` and are supplied via exact pure-Python secp256k1 curve stubs while `0x1536a90` itself runs on target bytes). No progress gate or `research/components.json` / `docs/PROGRESS.md` change is made here.

## Scope & Verified `.eh_frame` FDEs

Primary reconstructed functions:
1. **`0x36c8a10..0x36c93b5` (`2,469 B`, GOT slot `0x64e7868`)** — `Staking::register_validator` (Action arm 16 on `Exchange + 0x3f08`).
2. **`0x3c36ba0..0x3c374dd` (`2,365 B`)** — `CStaking::retire_signer` (called by `0x3c3d480` on signer change `0x3c3ea49` and unregister `0x3c3e77b`), covering its full B-tree `StakeHistory` walk (including height 8 & 9 unrolled/remainder paths), multi-level `BTreeSet` `jailed_signers` search/split, `OnceLock` cold path, and `L1Map` `retired_signers` Ring/B-tree promotion (`>= 64` on miss only) and demotion (`< 32`) transitions.

All 38 verified `.eh_frame` FDEs (2 primary + 36 callees, including `ed25519-dalek` decompression/negation/cofactored verify, pure-scalar SHA-512 `0x5c5f7b0`, `format!("VALIDATOR_JOIN{nonce}")`, `ethabi::encode`, Keccak-256, EIP-712 `Agent::encode_eip712`, `Signature::recover`, `L1Map` entry/insert/demote/promote, and `BTreeSet`/`BTreeMap` splits) execute on real `#115` target bytes (`38/38` entered).

Stubbed contracts only: allocator (`malloc`/`realloc`/`calloc`/`free`), `memcpy`/`memmove`/`memset`/`memcmp`, `Backtrace::capture` (`0x5c8afb0`), `Once::call_once` (`0x5c87d50`), and the 3 C `libsecp256k1` primitives (`0x632b660`, `0x632b7b0`, `0x632b480`).

## Observed Semantics

### 1. `0x36c8a10` (`Staking::register_validator`)

Entry ABI: `rdi` sret (`u16` tag at `+0`, optional boxed error at `+8`), `rsi` `&mut Staking` (`+0x20` `validator_to_state: L1Map<[u8; 32], ValidatorState>`, `+0x68` `allowlist: BTreeSet<[u8; 32]>`), `rdx` `&Address` (`hot_user`), `rcx` `&RegisterValidatorAction` (`0xc4` B: `+0x00` 64-B Ed25519 sig, `+0x40` 32-B `validator_key`, `+0x60` 32-B LE `r`, `+0x80` 32-B LE `s`, `+0xa0` `u64` `v`, `+0xa8` `u64` `nonce`, `+0xb0` 20-B `cold_user`), `r8d` `u8` `chain`.

Guard & write order observed on `#115`:
1. **Allowlist lookup (`0x36c8ade..0x36c8bc6`)**: searches `BTreeSet<[u8; 32]>` at `self + 0x68` (leaf keys at `+0x0`, `len` at `+0x16a`, edges at `+0x170`). Null root or miss returns `0x98` (`"Invalid validator"`).
2. **Ed25519 pubkey decompression (`0x36c8bee -> 0x1690c60`, `0x168d120`)**: unpacks 51-bit limbs (`y mod p`, accepting `p <= y < 2^255` and `(-0, y)`) and negates `X`, `T` (`-A`). Failure returns `0x98` (`"Invalid validator"`).
3. **Ed25519 cofactored verification (`0x36c8dc3..0x36c8e4b -> 0x169bd50 -> 0x169bb20`)**: verifies `validator_signature` over `format!("VALIDATOR_JOIN{nonce}")`. Enforces canonical `s < L` with top bit 0 (`0x168d450`), valid decompressed `R`, and cofactored check `8 * (R - (s*B - k*A)) == O` (`0x1690a00`, accepting order-2/torsion offsets where `diff != O` but `8*diff == O`). Any return byte `!= 4` returns `0x9a` (`"Invalid signature when registering validator"`).
4. **EIP-712 `Agent` digest (`0x36c8e64..0x36c90b5`)**: encodes `ethabi::encode(&[FixedBytes(validator_key), String("VALIDATOR_JOIN"), Uint(nonce)])` (`0x44e67b0`), hashes with Keccak-256 (`0x5cda910`/`0x5cdad40`) to `connection_id`, selects `source = "a"` iff `chain == 3` (`Mainnet`) else `"b"` (`Local=0`, `Sandbox=1`, `Testnet=2` at `0x36c9027`), and hashes EIP-712 `Agent(string source,bytes32 connectionId)` under domain `{name: "Exchange", version: "1", chainId: 1337, verifyingContract: 0x00..00}` (`0x46e1cb0`). Encoding failure returns `0x7e` (`"Unable to recover signer."`).
5. **Ethereum `ecrecover` (`0x36c9145 -> 0x1536a90`)**: byte-swaps LE `r`, `s` to BE, reads **only the low byte `v as u8`** (`0x1536abe`: `0|27 -> 0`, `1|28 -> 1`, `2..=26|29..=34 -> Err`, `>= 35 -> (!v_byte) & 1`), recovers secp256k1 pubkey (accepting high-S `< N`), hashes uncompressed 64-B `(X||Y)` with Keccak-256 and takes `[12..32]`. Recovery failure returns `0x7e`.
6. **Expected user check (`0x36c91d0..0x36c91fd`)**: recovered 20-B address must equal `action.cold_user`, else returns `0x12e` (`"Signer does not match expected user"`).
7. **Duplicate check & `L1Map` transition (`0x36c9202..0x36c924c -> 0x3cc8af0`)**: calls `L1Map::entry` on `self + 0x20`. Demotes B-tree -> Ring when `len < 32` **before** checking occupied/vacant (so even a `0x97` duplicate hit demotes a `< 32` tree), and promotes Ring -> B-tree when missing and `len >= 64` (never on hit). Occupied returns `0x97` (`"Validator already registered"`), leaving existing entries unchanged.
8. **Insertion & stake conservation (`0x36c924d..0x36c933e`)**: builds inner `L1Map<Address, u64> = { hot_user => 1 }` (`0x39013b0 -> 0x3bcbde0`), inserts `ValidatorState { stakes, hot_user, cold_user }` (`0x48` B) via `0x3f1a200 -> 0x3f1a830`, and returns `0x1a2` (`Ok`). Total stake increases by exactly `+1` on `0x1a2` and `+0` on every error.

### 2. `0x3c36ba0` (`CStaking::retire_signer`)

Entry ABI: `rdi` `&mut CStaking`, `rsi` `&Address` (`owner`), `rdx` `&Address` (`signer`).
1. Reads latest round from `self + 0x48` (`StakeHistory` `L1Map<u64, StakeRow>`): supports both wrapped compact ring (`cmovae` at `0x3c36ce7`) and arbitrary-height B-tree (including remainder loop `0x3c36c00` and 8x-unrolled spine walk `0x3c36c30` for heights `>= 8`), falling back to `0` (`0x3c36e72`) when empty/null.
2. Runs one-time static `OnceLock` (`0x64f01d8`) check (`0x3c36d01..0x3c36d4f`).
3. Inserts `signer` idempotently into `BTreeSet<Address>` at `self + 0x180` (`jailed_signers`), supporting multi-level search and 11-key leaf splits (`0x370bed0 -> 0x3506430`).
4. Upserts `signer -> (round, owner)` in `L1Map` at `self + 0x1e8` (`retired_signers`): demotes B-tree -> Ring if `len < 32` (`0x3db04c0` + `0x3904f30`), overwrites in place on hit (even at `len == 64`, no promotion), promotes Ring -> B-tree on miss when `len >= 64` (`0x3883600`), and inserts into B-tree with splits (`0x370d5e0 -> 0x35120e0`).

## Reproduce & Verification

From the repository root (Python 3, Rust/Cargo 1.95.0, GNU binutils in `PATH`):

```sh
p=research/work-items/RE-008-i3928-register-validator-emulation-115
python3 -Bu "$p/verify.py" --check | diff -u "$p/offline.log" -
python3 -O -B "$p/verify.py" --check   # must exit non-zero (-O guard)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
cargo test --manifest-path src/node115-staking/Cargo.toml --offline --locked
cargo test --manifest-path src/node115-staking/Cargo.toml --offline --locked --release
cargo clippy --manifest-path src/node115-staking/Cargo.toml --offline --locked --no-deps --all-targets
cargo check --manifest-path src/hl-node/Cargo.toml --offline --locked
```

## Results Summary

- **Emulated vectors**: `63` total (`39` for `0x36c8a10`, `24` for `0x3c36ba0`); `0x36c8a10` statuses: `0x1a2` x20, `0x7e` x5, `0x97` x4, `0x98` x4, `0x9a` x4, `0x12e` x2.
- **Instruction & FDE coverage**: `389/429` instructions executed in `0x36c8a10`, `394/460` in `0x3c36ba0`, `38/38` real `#115` FDEs entered.
- **Surgical ELF mutation controls**: `14/14` detected (`verify.py` verifies original `#115` instruction bytes and witness behavioral flips).
- **Isolated Rust mutation controls**: `10/10` killed in an isolated temporary crate copy with `rc == 101` and `"test result: FAILED."`.
- **Rust cross-check**: `register_validator_and_retire_signer_match_all_115_emulated_vectors` passes `63/63` in both debug and `--release`.
