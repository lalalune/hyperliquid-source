# RE-002 · Debug formatters of the ethers-signers wallet errors (eight windows)

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and an offline Rust
rebuild. No captured binary is executed.

## Observation

0x15600e0 (1,964 B) formats an enum whose variant names are those of `coins_bip32::Bip32Error`
(SeedTooShort, BadXPrivVersionBytes, MalformattedDerivation, NoRecoveryId, ...). It dereferences its first
argument twice, so it is the `<&Bip32Error as Debug>::fmt` instance with the derived impl inlined. Its two
callers format `ethers_signers::WalletError` (0x158fb90, strings Bip32Error, Bip39Error, EcdsaError,
HexError, IoError, MnemonicBuilderError, EthKeystoreError, Eip712Error) and `coins_bip39::MnemonicError`
(0x159fe60, strings InvalidWordCount, InvalidEntropyLength, InvalidPhrase, WordlistError). The same wallet
error tree also reaches the formatters of `coins_core::ser::SerError`, `base64::DecodeError`,
`signature::Error`, `eth_keystore::KeystoreError` and `bs58::decode::Error`.

## Build

[harness/src/main.rs](harness/src/main.rs) formats one `ethers_signers::WalletError` (ethers-signers 2.0.14,
resolved lockfile [harness/Cargo.lock](harness/Cargo.lock): coins-bip32, coins-bip39 and coins-core 0.8.7,
eth-keystore 0.5.0, signature 2.2.0, bs58 0.5.1, base64 0.21.7, k256 0.13.4), with jemalloc, opt-level 3,
ThinLTO, overflow checks and 16 codegen units. Derived Debug methods are inline, so these instances are
compiled in the crate that formats the error; in #115 that is a node crate, here the probe crate. Its unit
split is therefore a build device: with 1 or 4 units only one of the eight bodies matches
([offline.log](offline.log)).

## Result

[match.py](match.py) compares every compiled `fmt` body with each uncompared .text FDE of equal length.
Relocation fields are resolved against #115 memory, checked and never copied into the body. A window is kept
when every byte outside the relocation fields is equal, no data or import reference is contradicted and every
direct callee equals its compiled body. The type of each body is taken from a v0-mangled diagnostic build of the
same harness (same bytes, names logged in offline.log).

| start | bytes | raw-equal | function |
|---|---:|---:|---|
| 0x14c2070 | 1,202 | 1,066 | `<&coins_core::ser::SerError as Debug>::fmt` |
| 0x14d3bb0 | 197 | 158 | `<&base64::decode::DecodeError as Debug>::fmt` |
| 0x15600e0 | 1,964 | 1,739 | `<&coins_bip32::Bip32Error as Debug>::fmt` |
| 0x158fb90 | 1,737 | 1,546 | `<ethers_signers::wallet::private_key::WalletError as Debug>::fmt` |
| 0x159fe60 | 971 | 861 | `<&coins_bip39::mnemonic::MnemonicError as Debug>::fmt` |
| 0x15b89d0 | 172 | 148 | `<&signature::error::Error as Debug>::fmt` |
| 0x15d5450 | 995 | 879 | `<&eth_keystore::error::KeystoreError as Debug>::fmt` |
| 0x15ea990 | 642 | 534 | `<&bs58::decode::Error as Debug>::fmt` |

Eight windows, 7,880 bytes, none with a differing callee ([windows.json](windows.json)). They are
published-crate code: component foundation, dependency vendored-crates. Five of them were on the rust-core
p01 part list; 0x14c2070, 0x158fb90 and 0x15b89d0 were allocated to the constants, vendored-crates and
foundation parts by address and are registered here because the same build reproduces them.

Limits: which node function formats the wallet error is not shown; no linked-image equality or gate is claimed.

## Replay

    p=research/work-items/RE-002-node115-ethers-signers-error-debug
    (cd $p && sha256sum -c MANIFEST.sha256)
    CGU=16 $p/build.sh "$PWD/work/ethers-err"
    (cd $p && python3 match.py "$OLDPWD/work/ethers-err/objects")
    python3 tests/test_ethers_signers_error_debug_115.py

The build needs network access once to fetch the crates of the lockfile (cargo fetch), then runs offline.
