# RE-009 #3910 · Explicit EVM checkpoint failure order

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `3aeda8d96bb1e36b16a97baff232a2c5e2231e83`. Scope is
`src/node115-db/rocksdb-checkpoint/lib.rs::checkpoint_evm_at` and
`tests/explicit_failure_order.rs` in that crate.

## Evidence

[Selected instructions, data and relocations](target.txt) use ELF virtual
addresses. The [explicit save](../../RE-009-node115-current-evm-snapshot/README.md)
loads selector 2 into ECX and calls 0x1692ca0 at 0x38c3111. Three relocated
locations point at the 16 bytes of `db/src/db_hub.rs` at 0x4378d8.

| Location | Observed edge | Failure |
| --- | --- | --- |
| 62:41 | 0x1692cd9 checks the directory (mode mask 0xf000 against 0x4000). On a miss the builder receives mode 0x1ff and flag 1. Nonzero RAX at 0x1692d04 branches to 0x1692ec7. | 0x1692ef8 uses the 43-byte Result unwrap message at 0x47b363. |
| 66:14 | Null root at 0x1692d16 and depth borrow at 0x1692d87 both enter 0x1692f6c. | Slot 0x64df830 resolves to 0x1680c10, which loads the 43-byte Option unwrap message at 0x46e992. |
| 68:14 | 0x1692e02 calls [checkpoint creation](../README.md) at 0x1698c00. Nonzero RAX branches to 0x1692f00. | 0x1692f24 uses the same Result message and slot 0x64df6a0 as line 62. |

The [map lookup](../../RE-009-node115-db-hub-byte-key/README.md) and
[earlier stub comparison](../../RE-009-node115-storage-abci-logic-wave2-byte-matches/README.md)
supply context. The explicit native RocksDB path now unwraps preparation,
lookup and creation in order. Only success reaches marker construction
at 0x1692e77 and publication through 0x64e09e0 at 0x1692e90. A returned
marker error is dropped at 0x1692ea1. The fixture exposes that result
in Snapshot and retains its live-tree and UTF-8 checks as I/O errors.

## Reproduce

From the repository root after `make index fde-index`, use GNU binutils
2.42. The excerpts omit nearest-symbol labels and trailing whitespace.
FDEs provide context only. No target bytes are masked or executed.

```bash
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c - || exit 1
sha256sum "$b"
objdump --version | head -1
grep -E '^0x(1692ca0|1698c00|1680c10|1680c30|38c2e00)\b' work/index/node-115-fde.tsv
readelf -rW "$b" | grep -E '^000000000(64089c8|64089e0|64089f8|64df6a0|64df830|64e0928|64e0940|64e09e0) '
for range in 4378d8:4378e8 64089c8:6408a10 47b363:47b38e 46e992:46e9bd; do
  objdump -s --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b" | sed -n '/^ /{s/[[:space:]]*$//;p;}'
done
for range in 38c3103:38c3116 1500b1a:1500b2b 1692cd9:1692d1c 1692d83:1692da0 1692e02:1692e10 1692e77:1692ea3 1692ec7:1692f2c 1692f6c:1692f79 1680c10:1680c29 1680c79:1680c82; do
  objdump -dw -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$b" | sed -n '/^ /{s/ <.*//;s/[[:space:]]*$//;p;}'
done
```

[Before](before.txt) runs the new tests against the base lib.rs.
[After](after.txt) uses the patched implementation with the same test
and lockfile. Both logs retain the test output from the running count
onward with trailing whitespace trimmed. Panic hooks fire inside
catch_unwind. All four failures on the base returned ordinary errors.
The patched tests distinguish the two messages, exercise empty and
core-only maps, preserve a colliding file and old marker, and retry
through a real synthetic RocksDB checkpoint and staged marker move.

```bash
CARGO_PROFILE_DEV_DEBUG=0 cargo +stable test --locked --offline --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --target-dir work/ck-build --test explicit_failure_order -- --test-threads=1 --nocapture
CARGO_PROFILE_DEV_DEBUG=0 cargo +stable test --locked --offline --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --target-dir work/ck-build
CARGO_PROFILE_DEV_DEBUG=0 cargo +stable clippy --locked --offline --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml --target-dir work/ck-build --all-targets --no-deps -- -D warnings
cargo +stable fmt --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml -- --check
```

The full crate passed 3 unit and 4 integration tests. Clippy and formatting
passed with existing dependency warnings during builds. Cargo and rustc
were 1.97.1. Host doctor reported `error: toolchain '1.95.0-x86_64-unknown-linux-gnu' is not installed`.
Pinned integration remains with the coordinator.

The height and staged offline adapters retain their fallible contracts.
No claim covers exact error formatting after the Result prefix, panic
handling by outer callers, helper identity, races, byte equivalence or
any gate. Next trace the height caller's failure boundary separately.
