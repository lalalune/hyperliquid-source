# RE-009 / #3910 · account deletion and wrapped-contract metadata

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [static comparison](../RE-009-i3910-contract36/) checks the branch
conditions, address prefix, call targets and installer inputs. These
tests exercise independently written Rust against those expectations.

## Account commit

At `0x38c2a40` a deployment with zero length cannot create a contract
row. A supplied key other than zero or the empty digest is used directly.
A nonempty deployment under either empty key requires a digest before
the account emptiness test. The previous debug assertion rejected even
a supplied nonempty key on this path. An occupied row survives an
ordinary commit, including a row with different bytes.

Zero balance, zero nonce and an empty digest at `0x38c2cf0` select the
account deletion at `0x38c2d1b` and prefix deletion at `0x38c2d49`.
The latter uses 20 bytes at DB offset `0x1210`. The caller at
`0x38c3497` bypasses pending writes for the same empty result.
[db_adapter.rs](../../../src/evm/src/db_adapter.rs) now applies that
ordering. The existing explicit delete and the balance-width error
check remain intact. The previous re-creation test now supplies nonce
one so that it still exercises replacement and a later explicit delete.

[empty_account_115.rs](../../../src/evm/tests/empty_account_115.rs)
tests all 16 combinations of both empty hashes, a present or absent
account, both clear flags and absent or zero-length code. The address
has slots at both ends of its key range, a pending write, and a neighbor
with shared code. The test checks records and all checkpoint accumulators
after two commits. Positive controls keep just one field nonempty or
supply new code, including an explicit key distinct from its digest.

## System contracts

The installer at `0x434d2c0` can repair a stale value even when its
key is occupied. The [code table](../../../src/evm/src/fork_state.rs)
removes the old key-plus-code contribution and inserts the new one
when the bytes differ. Nonce, balance and unrelated code survive.
Matching account hash **and** matching code bytes select the return
at `0x434d518`, skipping all three metadata writes. A changed account
or code reaches the wrapped-token address check and the writes at
`0x434d706`, `0x434d7d8` and `0x434d868`.

[system_contracts.rs](../../../src/evm/src/system_contracts.rs) keeps
the slot loop inside that installation branch.
[contract_storage_115.rs](../../../src/evm/tests/contract_storage_115.rs)
checks the name, symbol and decimals encoding and nine combinations
of account and code states. The no-op case preserves modified slots
zero and two and the absence of slot one. Repairs restore all three.
Slot three survives either path. Reinstallation is idempotent.

## Linux x86-64 offline evidence

Boat 08 used rustc 1.95.0 with one compiler job and one test thread.
Each log starts with its Cargo command. These runs overlap.

| Source step | Failing control | Full EVM suite | Focused release |
| --- | --- | --- | --- |
| [Account fix](account.sha256) | [1 passed, 2 failed](account-before.log) | [261 passed](account-after.log) | [9 passed](account-release.log) |
| [Installer fix](SOURCES.sha256) | [3 passed, 1 failed](slots-before.log) | [262 passed](slots-after.log) | [10 passed](slots-release.log) |

The first control ran against the [113-input snapshot](../RE-009-i3910-contract36/RUST-SNAPSHOT.sha256)
plus the new empty-account tests. The second ran the extended installer
test against the account fix. Each failed for its asserted behavior.
An initial cached checkout lacked current fixtures. A private restore
then needed the path-selected sponge library. The 261 pinned inputs
include that library and the fixtures. A clean run from the repository
root with locally cached dependencies is as follows.

```sh
p=research/work-items/RE-009-i3910-empty-account
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/SOURCES.sha256"
python3 -BO research/work-items/RE-009-i3910-contract36/replay.py
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$PWD/work/evm-account"
cargo test --locked --offline -j1 --manifest-path src/evm/Cargo.toml --no-fail-fast -- --test-threads=1
cargo test --locked --offline -j1 --manifest-path src/evm/Cargo.toml --release \
  --test contract_storage_115 --test empty_account_115 --test transaction_execution_115 -- --test-threads=1
```

To reproduce the two historical implementations use a private copy.
Both patches have zero context. Restore the three touched files only
after verifying their exact postimages. The historical snapshot does
not require deleting the additional test file.

```sh
mkdir -p work
d=$(mktemp -d "$PWD/work/evm-history.XXXXXXXX")
cut -c67- "$p/SOURCES.sha256" | tar -cf - -T - | tar -xf - -C "$d"
m="$PWD/$p"
(cd "$d" && sha256sum -c "$m/SOURCES.sha256")
patch -R --batch --fuzz=0 -p1 -d "$d" < "$p/install.patch"
(cd "$d" && sha256sum -c "$m/account.sha256")
patch -R --batch --fuzz=0 -p1 -d "$d" < "$p/empty.patch"
(cd "$d" && sha256sum -c "$m/../RE-009-i3910-contract36/RUST-SNAPSHOT.sha256")
```

The source list contains inputs to these comparisons. The checked
out package and pinned compiler cache supply the wider environment.
The evidence establishes behavior of the in-memory adapter under
these conditions. The contract bytes in this reconstruction differ
from the embedded contracts. Persisted database encoding, all possible
producers of the six indirect calls, live restore and full node
equivalence remain open. No captured node was executed.
