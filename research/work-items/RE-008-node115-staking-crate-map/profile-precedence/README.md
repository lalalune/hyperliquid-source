# RE-008 follow-up: registration profile errors precede duplicate rejection

- Component: `staking`, within `RE-008-node115-staking-crate-map`.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `79a10fd1405d1a045b393314aa0419b123340b92`.
- Bounded question: when a registration has both an invalid profile and an
  already registered address, which error survives the native call chain?
- Result: native profile validation runs first. The Rust model previously
  returned `ValidatorAlreadyRegistered` before reaching that validation.
- Method: static ELF inspection and tests of independently authored Rust.
  The captured node and visor were not executed.

## Research lead and attribution

This investigation followed androolloyd's published HLX registration research,
particularly the ordering of preflight, profile/state registration, and the
subsequent self-delegation call. The public snapshot is
[`lastdotnet/hyperliquid-rust-docs` at `506f1e6b549f07a9110d21483a3a98515713f291`](https://github.com/lastdotnet/hyperliquid-rust-docs/tree/506f1e6b549f07a9110d21483a3a98515713f291).
Its [`data.json`](https://github.com/lastdotnet/hyperliquid-rust-docs/blob/506f1e6b549f07a9110d21483a3a98515713f291/data.json)
contains the evidence entry
`docs/re/native_routine_sweep/validators-consensus-followup/README.md`.
The associated public overview is in
[`reference.html`](https://github.com/lastdotnet/hyperliquid-rust-docs/blob/506f1e6b549f07a9110d21483a3a98515713f291/reference.html).

That snapshot targets **Mainnet 113**, hash
`67cc6e8a0674b371cfeda73f6d772003ab2a2c4e4d6cd90fbc09190a2cc52c68`.
It is a research lead, not evidence that an address or behavior applies to
#115. The error-precedence result below was established independently from
the authenticated #115 bytes. No HLX implementation, pseudocode, or document
text is imported. Public bundle and normalized-entry hashes are recorded
separately in `references.json`; the private source binding is reported
provenance, not source inspected for this change.

## Direct #115 observations

All addresses below are ELF virtual addresses, before any runtime rebasing.
`evidence.json` binds the inspected code to its full artifact digest, decoded
FDE ranges, retained windows, instruction bytes, and the profile-validator
relocation. FDE ranges describe unwind coverage; control-flow interpretation
comes from the instructions and branch destinations, not from the ranges alone.

| Point | Native observation | Consequence for this change |
| --- | --- | --- |
| `0x3c3d5d3` / `0x3c3d5de` | Compare registered count to `999`; branch to registration when count is at most that value | The capacity error `0x96` still precedes both later checks |
| `0x3c3d85f` | Call profile wrapper `0x3c3a700` | Profile validation occurs before active-validator insertion |
| `0x3c3d869` / `0x3c3d86e` | Compare returned tag with success `0x1a2`; a different tag branches to `0x3c3dd83` | A profile error bypasses duplicate detection |
| `0x3c3de3e` / `0x3c3de43` | Store the returned tag and leave through `0x3c3f0e6` | The caller preserves the profile error |
| `0x3c3d911` | Call `0x4225b80` only after the successful profile branch | This is the later active-validator registration/duplicate helper |
| `0x4225b9d` / `0x4225ba6` | Prepare `0x97`; an occupied entry branches to the result writer | A valid duplicate still reports already registered |
| `0x3c3a877` | Call primitive validator through slot `0x64e9650`, whose relative relocation resolves to `0x469b540` | Establishes the primitive validation implementation behind the wrapper |
| `0x3c3a885` / `0x3c3a88a` | Primitive failure branches to `0x3c3a949` before later collision scans | Primitive profile errors are not displaced by a later duplicate |
| `0x3c3a9e1` | Store the primitive's returned tag | The wrapper also preserves the original error |

The primitive validator's error-tag writes are:

| Invalid profile field | Tag | Instruction VA |
| --- | --- | --- |
| Non-global IPv4, without an exemption | `0x12f` | `0x469b5e1` |
| Empty name or name longer than 50 bytes | `0x130` | `0x469b5f6` |
| Empty description or description longer than 1,000 bytes | `0x131` | `0x469b60f` |
| Commission outside the accepted range | `0x132` | `0x469b624` |

The existing primitive validator and its bounds are unchanged. This patch
moves its call across the duplicate guard, while retaining the preceding
admission, chain, amount, balance, and capacity checks.

## Counterexample and implementation

The regression fixture first registers a valid address with zero initial
stake and a zero minimum self-delegation requirement. It then attempts another
registration for that address with an empty name. These inputs avoid the
earlier economic guards and isolate the native profile/duplicate ordering.

| Source | Observed reconstructed result |
| --- | --- |
| Pinned base | `ValidatorAlreadyRegistered`, native tag `0x97` |
| This change | `NameLengthOutOfRange { len: 0 }`, native tag `0x130` |

Implementation:
`src/node115-staking/src/validator_lifecycle.rs::register_validator`.
Regression fixture:
`src/node115-staking/tests/registration_profile_precedence.rs`.
No dependency, Cargo manifest, public API, or state representation changes.

The same new test file fails on the unmodified base source: **2 tests pass,
4 fail**, exit `101`. With the reordered call, the entire staking crate passes:
**20 unit tests, 2 existing integration tests, and 6 new integration tests**,
exit `0`. The before/after logs are retained under `checks/`.

The six regression tests cover the four profile-error classes, lower/upper
string-length boundaries, simultaneous errors, the private-IP exemption,
the unchanged valid-duplicate error, capacity at 999/1,000 validators, and
earlier Local-chain/amount/balance errors. Every rejected call compares the
entire state before and after. The observed native branch order supplies
the expected behavior; expectations are not derived by running a second
copy of the modified algorithm.

## Reproduce

From the repository root, with the pinned LFS artifact materialized, Rust
1.95.0 and Capstone 5.0.7 installed:

```sh
python3 -B research/work-items/RE-008-node115-staking-crate-map/profile-precedence/verify.py
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test registration_profile_precedence -- --test-threads=1
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml -- --test-threads=1
python3 -B -m unittest discover -s tests -p test_node115_staking_crate_map.py -v
```

The existing map test needs `make fde-index` once and the repository's Capstone
dependency. The retained evidence records the tool version, and the static
verifier reports the corruption controls. None of these commands runs the
captured native executable.

To reproduce the failure without changing the current checkout, extract the
base `src/` tree and `rust-toolchain.toml` with `git archive`, copy only the new
test fixture into that tree, and run the same regression command there:

```sh
baseline_dir=$(mktemp -d)
git archive 79a10fd1405d1a045b393314aa0419b123340b92 src rust-toolchain.toml | tar -x -C "$baseline_dir"
cp src/node115-staking/tests/registration_profile_precedence.rs "$baseline_dir/src/node115-staking/tests/"
(cd "$baseline_dir" && cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test registration_profile_precedence -- --test-threads=1)
```

That last command is expected to fail with assertion errors and exit `101`,
not with a build/import error. The pinned base must be present in the local
Git object store. Tool versions, source/test digests, exact checks, and any
environmental or repository-wide failures are retained in `checks/`.

### Local validation limits

`make verify` and `make reproduce` stop at the public-key import in this
environment: GPG cannot connect to its agent socket. The artifact SHA-256
checks pass before that failure. Separate offline detached-signature checks,
using the same public key dearmored into a keyring, succeed for both node and
visor and validate the pinned primary fingerprint. The exact commands and
status output are retained in `checks/validation.log`; this is not reported
as a successful `make verify` or `make reproduce` run.

The full `make test` run was interrupted during file 52 of 1,779 after the
first 51 files completed. It is incomplete, not a full-suite pass. The
staking crate, the original staking-map tests, and the bounded static verifier
were run separately to completion. Repository import and catalogue checks also
pass. The PR remains a draft pending complete repository-wide validation.

## Scope and remaining gaps

This establishes **primitive-profile-error precedence over the duplicate
guard in the existing Rust registration model**. It does not establish full
validator lifecycle parity or compiled-code identity. No byte-coverage entry
or component acceptance gate is advanced.

The full native profile wrapper also has signer/IP collision checks and
related tags (`0x133`, `0x134`, `0x137`) not supplied by this patch. Complete
registration additionally requires shared delegation writes, inserted-state
defaults, and `unjailed` behavior. The inspected #115 front end performs a
post-registration self-delegation call at `0x2c77af7` and has an error-disposal
path before returning success; this lead is not implemented or counted here.
The existing scalar `available_balance`/`total_delegated` projection is not
evidence of that integration.

Next bounded question: recover the remaining registration state writers and
their shared delegation/jail ownership before integrating the post-registration
call. Preserve native error retention and partial writes when doing so.
