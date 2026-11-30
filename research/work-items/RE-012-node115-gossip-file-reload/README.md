# RE-012 gossip configuration reload from file metadata

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `576fbd049a77bc4a6f3f6fb467c75845af4c42d8`.

## Reconstructed operation

The previous runtime interface required its caller to supply a three-word
stamp and an already constructed config. The file entry point now reads
metadata, constructs the stamp and calls the supplied config loader only when
that stamp is strictly newer. If loading or validation fails, the previous
config and accepted stamp remain available for a retry.

| Observed transfer in the captured ELF | Independent Rust |
| --- | --- |
| The metadata adapter uses directory fd -100 and flags 0. Both successful Linux stat paths place modification seconds and nanoseconds at output offsets `+0x78/+0x80`. | `std::fs::metadata` follows the path, including its final symlink. The caller obtains the Unix modification fields from that result. |
| Producer `0x15027d0..0x15028e1` rejects invalid nanoseconds, elapsed-time errors and seconds beyond u32. Instructions at `0x150287a..0x1502888` store the packed date, second within the day and literal zero. | The existing `node115_base::time::split_unix_day_seconds` validates the domain and constructs the date. Valid changes within a second compare equal. |
| Reload owner `0x57d2f80..0x57d329b` compares three dwords at `0x57d3009` onward. The newer path passes the saved path pointer and length to `0x50dbcb0` at `0x57d304d`. Only the successful payload path reaches the cached stores at `0x57d317f`, `0x57d3189`, and `0x57d3192`. | The holder compares before invoking its loader, then validates and commits the config and stamp together. Its existing raw-stamp API uses the same update path. |

All addresses are linked ELF VAs before load bias. The indexed FDEs, original
instructions, call and relocation targets and corruption controls are retained
in the [timestamp projection](../RE-012-node115-gossip-mtime-precision/README.md),
[stat64 fallback](../RE-012-node115-gossip-stat64/README.md) and
[cache gate](../RE-014-gossip-reload-115/README.md) packets.

## Reproduce

Run from repository root on Linux x86-64. The [offline log](offline-log.txt)
includes commands, output, tool versions, pre-change compilation failure,
target-derived test vectors, and the individual Rust test results. The date
oracle reads the captured constructor's immediate operands and two read-only
tables. It does not execute the captured program.

```sh
PYTHONPATH=tools python3 -B research/work-items/RE-012-node115-gossip-mtime-precision/verify.py
PYTHONPATH=tools python3 -B research/work-items/RE-012-node115-gossip-stat64/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --release --manifest-path src/hl-node/Cargo.toml
```

The tests exercise second and day boundaries, leap day and the u32 ceiling,
negative seconds and invalid fractions. A synthetic local file and symlink
exercise parser suppression for equal and older timestamps, rejection of a
missing file, and retry at the same timestamp after a failed parse or
validation. The package tests also exercise the source-built application's
existing offline and loopback operations.

## Source-built container

Testing this runtime through the Linux/amd64 Docker build exposed a delivery blocker. The repository toolchain override asked Rustup for a channel manifest inside an offline build. The pinned Rust image already provides the compiler, standard library and Cargo needed by the release build. The Dockerfile now uses that toolchain and pins both base images and the build frontend by digest.

Two uncached builds with the same timestamp produced identical 30,139,392-byte image archives. A container started as UID/GID 10000 and two Testnet dry runs using one named volume printed the same height-zero ABCI root. The default command exits after initialization. Continuous operation, live state synchronization and whole-ELF identity remain open. [Commands, failures, hashes and container output](container-log.txt)

The parser grammar, diagnostics stored in the native error carrier, polling
predicate and concurrency around the native owner remain open. The new
entry point accepts the parser as an argument. No additional bytes or
component gates are claimed. The next question is how callee `0x50dbcb0`
prepares the file contents and selects the concrete gossip-config decoder.
