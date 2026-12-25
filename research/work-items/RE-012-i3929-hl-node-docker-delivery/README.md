# RE-012 · Docker delivery of `hl-node` with 3-shard RocksDB, OpenSSL and thin-LTO/strip profile (RR-07)

- Component: `src/hl-node` image; issues #3929 (release requirement 7) and #11358. Also repeats the container parts of RR-05 and RR-09.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: commit `aa5012ade2b3eb9e4b30628a4f7d8d6b18d39840`.
- Status: delivery check of existing reconstructions after 3-shard native RocksDB (`6ff5c11327`), `#115` thin-LTO/strip release profile (`91ac97b963`), aligned `Cargo.lock` (`c753190645`), `#115` 2 MiB `/evm` body cap (`e79a3495b7`), `visor_abci_state` persistence (`34b677f77a`), native RocksDB `EvmState` 59/59 root wiring (`3e6d83b58e`), and `#115` `0x2c71250` HyperEVM -> L1 effects wiring (`205c43466d`, `dc913731f9`). It has no new target observation and requests no gate. The captured node was not run.

## Question

After wiring all three native RocksDB shards (`EvmState`, `Exchange`, `Rpc`), switching `[profile.release]` to `#115` thin LTO + `strip = "symbols"` + `overflow-checks = true`, aligning `Cargo.lock` versions (`bzip2-sys 0.1.12+1.0.8`, `smallvec 1.13.2`, `tracing-core 0.1.34`), adding the 5 s `visor_abci_state` writer, and raising `/evm` `EVM_RPC_MAX_BODY_BYTES` to `#115` 2 MiB (`0x20_0000`), does `src/hl-node/Dockerfile` still build completely offline, produce byte-identical binaries and notices across two independent builds, ship all required notices, and pass unprivileged runtime, persistent volume, `HEALTHCHECK`, restart, `SIGKILL`, and two-container sync verification?

## Result

Yes, after updating `acceptance.sh` to send `2,097,153` bytes (`> 2 MiB`, matching `#115` `EVM_RPC_MAX_BODY_BYTES = 0x20_0000`) for the `413 Payload Too Large` check and adding checks for all three native RocksDB shards (`EvmState/CURRENT`, `Exchange/CURRENT`, `Rpc/CURRENT`), `hyperliquid_data/visor_abci_state.json`, and the live `HEALTHCHECK` probe. [container-acceptance.log](container-acceptance.log) and [container-trades.log](container-trades.log) hold the full output.

| Check | Result |
| --- | --- |
| Two sequential builds with `--no-cache --network=none --platform=linux/amd64` (`SOURCE_DATE_EPOCH=1704067200`) | byte-identical `/usr/local/bin/hl-node` (SHA-256 `26711b026a75127d93e01664d76b85b0298e3be4b7fdd1a64f6174d1faca792d`) and byte-identical notices (SHA-256 `6457990e908d014bb12aeb09b2f99bb1c22cde0bda53fd74d3ffa1d3623c372c`) |
| Build time | trial 1 took `640 s`, trial 2 took `790 s` (`CARGO_BUILD_JOBS=4`, thin LTO + symbol stripping) |
| Builder image | needs no change: `librocksdb-sys` uses stored bindings for `x86_64-unknown-linux-gnu`, so `libclang` is not required |
| Shared libraries | all 7 `#115` `DT_NEEDED` libraries (`libstdc++.so.6`, `libssl.so.3`, `libcrypto.so.3`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`, `/lib64/ld-linux-x86-64.so.2`) resolved in pinned `ubuntu:24.04` |
| Notices in `/usr/share/doc/hl-node` | 64 of 64 linked vendored packages (`missing=0`, including `bzip2-sys-0.1.12+1.0.8`, `smallvec-1.13.2`, `tracing-core-0.1.34`, xxHash, snappy C API, divsufsort), root MIT `LICENSE`, and 7 Rust standard library notice files |
| Run as `uid=10000(hluser)`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--network none` | `interfaces: lo`, `/health` 200, live `HEALTHCHECK` probe OK, `/info`, `/evm` (`eth_chainId` `0x3e6`, JSON-RPC batch, `> 2 MiB` `2097153` -> `413 Payload Too Large`), `POST /shutdown` exits `0` |
| Persistent volume (`/home/hluser/hl/data`) | all 3 native RocksDB shards (`EvmState/CURRENT`, `Exchange/CURRENT`, `Rpc/CURRENT`), checkpoint files, and `hyperliquid_data/visor_abci_state.json` persisted under `--read-only` rootfs |
| Clean restart (Boot #2) and `SIGKILL` recovery (Boot #3, matching `STOPSIGNAL SIGKILL`) | identical `abciStateRoot` (`0x482138134948aa736cc591c5945d2d8f57ec36307345b14fd31ba8b5cafaf08d`), `SIGKILL` exit `137`, clean recovery `/shutdown` exit `0` |
| Corrupt `lt_hashes.json` negative control | fail-closed startup rejection, exit code `4` |
| Two-container loopback sync (`container-trades.log`) | follower syncs 3 signed blocks (trade + funding) to exact native `root4` (`0xdab8f2b18dab5be0900b11933d12d86df7793e599ddf73640bc68dfc03c3d2b4`) and `clearinghouseState`, survives `SIGKILL` restart with identical root/state, Docker `HEALTHCHECK` reports `seed: healthy` (probe passes with server, fails without), 1-byte `ledgers.bin` corruption rejected with exit code `4` |

This is the fourth run of the packet (previous runs: `52e0d59c493`, `3513d4f2a3a`), refreshed at `aa5012ade2` (`443` locked packages, `333` linked `src/*` directories, `Cargo.lock` `87ee331f…`, context archive `d5583370…`).

## Repaired: notices that only a source header states

`collect-notices.sh` copied licence files only. Three groups of compiled files have a notice that binary copies must include, but that no
licence file repeats: xxHash and XXPH3 in RocksDB (Yann Collet, BSD-2-Clause), the C interface of snappy (Martin Gieseking, BSD-3-Clause) and
divsufsort in zstd (Yuta Mori, MIT). The script now also copies four of these source files. `tests/test_hl_node_notices_115.py` derives the
holders from the recorded list of compiled files and fails without the copies.

## Repeat

```sh
mkdir -p work
git ls-files -z -- LICENSE src rust-toolchain.toml | tar -cf work/context.tar --null -T -
for t in 1 2; do docker build --no-cache --platform linux/amd64 --network none --build-arg SOURCE_DATE_EPOCH=1704067200     -t hl-node115:$t -f src/hl-node/Dockerfile - < work/context.tar; done
p=research/work-items
bash $p/RE-012-i3929-hl-node-docker-delivery/acceptance.sh hl-node115:1 hl-node115:2 "$(git rev-parse HEAD)"
mkdir -p src/hl-node/examples && cp $p/RE-012-i3929-container-trades/seed.rs src/hl-node/examples/
cargo +1.95.0 run --offline --locked --manifest-path src/hl-node/Cargo.toml --example seed work/data
rm -rf src/hl-node/examples
bash $p/RE-012-i3929-container-trades/acceptance.sh hl-node115:2 "$PWD/work/data"
python3 $p/RE-012-i3929-hl-node-docker-delivery/verify.py
```

Do not run the two builds at the same time. BuildKit can share equal steps between running builds, and they would not be independent.

## Limits

- The image IDs differ (`sha256:48024425…` vs `sha256:36bf4990…`). Only the compiled binary and bundled notices are claimed to be reproducible.
- The binary is not byte-identical to a native host build whose source paths and C++ toolchain differ.
- `RE-012-i3929-container-sync/acceptance.sh` no longer runs with this image: it reads orders from `webData2`, which the node refuses while state is unloaded. `container-trades` covers sync, restart, `HEALTHCHECK`, and corruption.
- The notice test uses the compiled files recorded for the RocksDB crate alone. `hl-node` links the same vendored versions.
- State roots are those of this engine on synthetic checkpoints, not a captured `#115` state file. Blocks come from a trusted local peer. Live public networking stays disabled (RR-08).
