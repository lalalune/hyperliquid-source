# RE-012 #3929 RR-07: offline Docker delivery with native RocksDB and OpenSSL linked

- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit built: `cb67a97b623df277f9126af5a05d02b759f52aa9`.
  - `src/hl-node/Dockerfile`: SHA-256 `fef5232d6aded603edd721907496455c181b17d385a3ba8b715fdd6760fb58eb` (unchanged).
  - `src/hl-node/Cargo.lock`: SHA-256 `eea78785b57983f86e1531244f0245951e31f4f890f261228b0bf8f78a4e05b9`, 442 packages, 0 `registry+`/`git+` sources.
    A later lock (one added `shlex 1.3.0` edge) was rebuilt and accepted by the same script in
    [RE-012-i3929-send-slack-alert-shlex-quoting](../RE-012-i3929-send-slack-alert-shlex-quoting/container.md), which now pins the live lock.
  - `src/hl-node/collect-notices.sh`: SHA-256 `e0686a8a3bd830e1b54451847269646dba88be3b891f0369a17eb491bc1fd787`.
- Bounded question: the last container evidence
  ([RE-012-i11358-native-rocksdb](../RE-012-i11358-native-rocksdb/README.md),
  2026-12-19) predates the OpenSSL `native-tls` client
  ([RE-012-i11360-https-client](../RE-012-i11360-https-client/README.md)).
  Does the pinned offline Docker build still produce a reproducible image with
  both native libraries linked? Do the runtime base and the notices cover the
  new libraries?

No captured executable was run. Every build step and container ran with
`--network=none`. Pulling the two digest-pinned base images was the only
registry access. All state is synthetic, created by the image on a fresh
volume.

## Builder and runtime prerequisites (checked, no change needed)

- `librocksdb-sys` needs no libclang in the builder. Its build script copies
  the validated pregenerated bindings for `x86_64-unknown-linux-gnu`
  (RE-012-i11358). `g++` from `rust:1.95.0-bookworm` compiles RocksDB and its
  compression libraries. `openssl-sys` 0.9.109 builds against the builder's
  system OpenSSL. Both trial logs show these crates compiling with exit 0.
- The pinned `ubuntu:24.04` runtime already ships `libssl.so.3`,
  `libcrypto.so.3` and `libstdc++.so.6`. `ldd` resolves every dependency
  (`ldd_unresolved=0`), so the Dockerfile needs no added runtime package.

## Linkage compared with #115

`readelf -d` on the image binary gives the same seven `DT_NEEDED` entries as
#115:

| #115 order | image binary order |
| --- | --- |
| libstdc++.so.6 | libssl.so.3 |
| libssl.so.3 | libcrypto.so.3 |
| libcrypto.so.3 | libstdc++.so.6 |
| libgcc_s.so.1 | libgcc_s.so.1 |
| libm.so.6 | libm.so.6 |
| libc.so.6 | libc.so.6 |
| ld-linux-x86-64.so.2 | ld-linux-x86-64.so.2 |

The sets are equal. Only the first three are ordered differently, which
matches #115 listing the C++ library before the Rust OpenSSL bindings. This is
a link-order gap and is not claimed as matched.

## Results

`container-build-trial1.log` and `container-build-trial2.log` are the raw
logs of two `docker build --no-cache --network=none --platform=linux/amd64
--build-arg SOURCE_DATE_EPOCH=1704067200` runs (Docker 29.7.0), with ANSI
colour removed. Both exited 0.

`container-acceptance.log` is the output of `container-acceptance.sh`:

| check | result |
| --- | --- |
| image IDs | `sha256:c26b7226…0d778`, `sha256:d959613b…f4218` |
| `/usr/local/bin/hl-node` in both | `0d0ad337dab799dfa1c774144e833b26f79806b4e329023a66340edfcc020a8b` (byte-identical) |
| runtime user | `uid=10000(hluser) gid=10000(hluser)` |
| `/usr/share/doc/hl-node` | root `LICENSE`, 6 Rust notices, 63 vendored package notice sets, 0 missing |
| newly linked notices | rocksdb 0.21.0, librocksdb-sys 0.11.0+8.1.1, bzip2-sys, libz-sys, lz4-sys, zstd-sys, openssl 0.10.73, openssl-sys 0.9.109, native-tls 0.2.12, tokio-native-tls 0.3.1 all present |
| boot 1 (fresh volume) | `/health` 200; `/info` `exchangeStatus` and `spotMeta` 200; `/evm` `eth_chainId` → `0x3e6`; batch `[eth_chainId, eth_blockNumber]` 200; `/shutdown` 200, exit 0 |
| boot 2 (clean restart) | native `EvmState/CURRENT` and `OPTIONS-000007` present, no `default.kv`; `/health` 200; exit 0 |
| boot 3 | `SIGKILL` exit 137, then restart `/health` 200, clean exit 0 |
| negative control | corrupted `checkpoint/0/lt_hashes.json` is rejected at startup, exit 4 |

The release test suite of the same source, built outside Docker with an empty
`CARGO_HOME`, also passed: 122 test binaries, 881 tests, 0 failed
(`cargo +1.95.0 test --release --offline --locked --manifest-path
src/hl-node/Cargo.toml --no-fail-fast`). `release-tests.log` keeps the
`Running`, per-test and `test result` lines of that run, without compiler
warnings.

## Reproduce

```bash
for t in 1 2; do
  docker build --no-cache --network=none --platform=linux/amd64 \
    --build-arg SOURCE_DATE_EPOCH=1704067200 -f src/hl-node/Dockerfile -t hl-node-rr07:trial$t .
done
research/work-items/RE-012-i3929-rr07-rocksdb-openssl-container/container-acceptance.sh \
  hl-node-rr07:trial1 hl-node-rr07:trial2
```

## Limitations

- Only the `hl-node` binary is reproducible. The image IDs differ, as in the
  earlier packets.
- The image serves local state only. Live Mainnet/Testnet peers (RR-08) are
  not authorized and were not contacted, so RR-08/09/10 do not change.
- Neither the binary nor the whole ELF is claimed equivalent to #115.
  `DT_NEEDED` order differs as shown above.
- No catalogue gate is edited by hand. Whether RR-07 is satisfied is decided
  by `tools/catalogue.py` and review.

This packet no longer pins the live `src/hl-node/collect-notices.sh`. The script gained four source notices
([docker delivery packet](../RE-012-i3929-hl-node-docker-delivery/README.md)) and `tests/test_hl_node_notices_115.py`
checks it. The records here stay as they were for the script `e0686a8a…`.
