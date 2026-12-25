# RE-009 · #3923 · Named Locus accounts and vaults

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `3ec973d625a1aced38545d4d46000651ed099323` with the
[typed core](../RE-009-node115-abci-typed-checkpoint/) and this change.
The [Rust module](../../../src/node115-abci/src/state/named_checkpoint_typed/accounts.rs)
owns the two codecs in the typed checkpoint interface. The earlier interface
preserved both fields as opaque slices. The new one regenerates each field
from owned records and can reject a malformed or noncanonical value.

## Evidence

All addresses are original ELF virtual addresses. [operands.tsv](operands.tsv)
includes file offsets and unmasked bytes. [verify.py](verify.py) checks the
digest and FDE starts, decodes the selected operands and uses the repository's
offline x86 interpreter. No captured program ran.

| Locus index | Reader call → helper | Payload → stored, relative to RSP | Compact writer call, source | Expanded writer call, source | Helper |
| --- | --- | --- | --- | --- | --- |
| 4 `ust` | `0x332cb7e → 0x30afe30` | `+0xc70 → +0x220`, 72 bytes | `0x5480bbe`, `+0x968` | `0x5481b6e`, `+0x14d8` | `0x52b2230` |
| 12 `vlt` | `0x332cc54 → 0x31b4c30` | `+0xc78 → +0x1b8`, 32 bytes | `0x5480cd0`, `+0xa18` | `0x5481c80`, `+0x1588` | `0x5673e00` |

The Exchange visitor enters Locus at `0x2fd78dc → 0x332c430`. The harness
stops a successful read at `0x332de6e`, before the missing-field checks.
For each single field the stored header exactly matches the indicated
scratch slice. The verifier supplies this header and its live allocations
to `0x5480950` and `0x5481900` with named options `00 04 00 01 00`.
The [core interpreter](../RE-009-node115-abci-typed-checkpoint/verify.py)
models unrelated children as fixints and interprets the empty aux trailer.
The verifier checks the field key, call target and byte range. It reads the
output through the same visitor and requires both writers to reproduce it.

* `ust` dispatches through `0x4704120` and `0x33a2a10`. The writer
  advances by 96 bytes in insertion order and calls `0x54a8880` for
  each row. All ten members can disappear. The three-word clock comparison
  uses `0x00f6401a,0,0`. An extra nanosecond keeps the clock. Uppercase
  `R` and lowercase `r` have distinct positions. Both signed integers
  use `0x4e386d0`. Nondefault `a` names are `i,z,u,p`, and a present
  `s` is `s` or `v`. See the [earlier direct reader](../RE-012-i11358-state-file-locus-ust/).
* `vlt` dispatches maps and pair arrays through `0x375ffd0` and
  `0x378bf20`. Both reach the Vault reader `0x3112830`. This independently
  tests the reader copy used here, beyond the
  [earlier direct reader](../RE-010-node115-vault-withdrawal/locus-vlt/).
  `0x5673e00 → 0x52d78b0 → 0x4d7ee30` emits a sorted pair array with
  all thirteen row keys. Outer addresses differ from `vault_user`.
  The examples include all three relationships, duplicate child addresses,
  both status names, the `pool_user` alias, sorted followers, a negative
  zero duration and an exact NaN payload in a follower fraction.

## Implementation and comparison

The Rust module uses the established `state_ust::Ust` reader and adds its sparse
writer. `Vaults` wraps `UserMap<VaultLockups>` and uses
`state_vaults::encode_checkpoint_vaults`. The typed API also checks duplicate
user edits and duration validity. These are local admission checks on mutable
Rust values. The isolated node reader accepts some alternate encodings which
the strict named interface rejects after byte comparison.

| Replayed values | Populated | Alternate |
| --- | ---: | ---: |
| `ust` | [277 bytes](populated-locus-4.rmp) | [148 bytes](alternate-locus-4.rmp) |
| `vlt` | [1,086 bytes](populated-locus-12.rmp) | [366 bytes](alternate-locus-12.rmp) |

[replay.tsv](replay.tsv) stores the four differing inputs, exact outputs and
four refused markers. [boundaries.tsv](boundaries.tsv) adds eight accepted
and nineteen rejected cases including each signed marker transition. A dash
marks an inapplicable error tag or an absent encoding on refusal. The
duplicate-then-nil control distinguishes immediate duplicate detection in
`ust` (24 bytes still unread) from `vlt` where the subsequent invalid row
wins. [together.tsv](together.tsv) exercises both values in one Locus map,
without translating pointers. All four combinations of fixture and key order
preserve the isolated writer bytes. Four repeated Locus keys fail before the
second value is consumed. Rust tests additionally reject every proper prefix
of all four canonical values and exercise valid and invalid edits.

## Reproduce

Run in the repository root on Linux x86-64 with Python 3.12, Rust 1.95.0,
the pinned ELF and cached dependencies. [offline.log](offline.log) records
the test environment, source and lockfile hashes, verifier output and Rust
test results. The isolated integration run supplemented the two base frames
with these values and included a temporary test for the four wrong markers,
four noncanonical inputs and two invalid edits. The shared integration test
count can change as other fields are added.

```sh
p=research/work-items/RE-009-node115-abci-accounts-checkpoint
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --check src/node115-abci/src/state/named_checkpoint_typed/accounts.rs
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1 CARGO_PROFILE_TEST_DEBUG=0
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml --lib named_checkpoint_typed::accounts
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test named_checkpoint_typed
```

## Limits

The allocation, library and error-constructor models are inherited from the
core. The local verifier resolves the `memcpy` import at `0x64df508` before
the register calls and supplies initialized deterministic thread-local keys
for the sequence and bin branches. The reader-to-writer header handoff is an
inference checked by re-reading and by both map orders. The fixture size is
limited to the one-entry interpreter buffer. This does not measure native
allocation failures, large-map performance, every alternate input, or an
authenticated checkpoint. The existing `Ust` reader scans preceding rows
for duplicates. No compiled code identity, relocation or helper closure,
full restore, state root or milestone credit is claimed. The next question
is how the two decoded collections contribute to raw root slot zero.
