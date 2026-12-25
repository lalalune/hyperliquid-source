# RE-012 · Docker delivery of `hl-node` with RocksDB and OpenSSL (RR-07)

- Component: `src/hl-node` image; issue #3929, release requirement 7. It also repeats the container part of RR-05 and RR-09.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: commit `52e0d59c4936ee2545b9beb19437cdde18b7e3de`.
- Status: delivery check of existing reconstructions, and a repair of the shipped notices. It has no new target observation and
  requests no gate. The captured node was not run.

## Question

The previous run (`319336771e`, 385 packages) predates native RocksDB and OpenSSL. Does `src/hl-node/Dockerfile` still build without a
network, give the same binary twice, ship the needed notices, and run?

## Result

Yes, with one repair to the notices. [container-acceptance.log](container-acceptance.log) and
[container-trades.log](container-trades.log) hold the output.

| Check | Result |
| --- | --- |
| Two builds with `--no-cache --network=none`, one after the other | same binary, SHA-256 `d048ac56bc12f3511588d235ae1d85929afe6eb0f0f6334817203f708404b2cb`, and same notices |
| Build time | the second build took 1,667 s, with four jobs on a machine shared with two test suites |
| Builder image | needs no change: `librocksdb-sys` has stored bindings for this target, so libclang is not used |
| Shared libraries | the 7 of #115, all present in the pinned `ubuntu:24.04` |
| Notices in `/usr/share/doc/hl-node` | 64 of 64 linked vendored packages, the MIT licence, and 7 files for the Rust standard library |
| Run as UID 10000, read-only root, no capabilities, no network | `/health`, `/info`, `/evm`; a request over 1 MiB gets 413; `POST /shutdown` exits 0 |
| Restart from the volume, and after SIGKILL | same state root |
| Corrupt `lt_hashes.json` | refused with exit code 4 |
| Two containers | the follower fetches three blocks with a trade and a funding payment, and keeps root and account state after a kill |

This is the second run of the packet. The first, on commit `a1b7eedacf5c`, came before `shlex` was linked and before later engine changes.

- The first try of build 2 ended after 77 s, before any compilation, with "frontend grpc server closed unexpectedly" from BuildKit on
  a loaded machine. It was started again from the same source archive (SHA-256 `8d64b340…`).
- With the block data of the first run, the follower refused the blocks: it computed another state root for height 4 than they state.
  Data written by `seed.rs` from this commit has the computed root, and the run passes. Roots 1 and 2 are the same in both sets, 3 and 4
  are not. So the data must come from the same source as the image. Which engine change moved root 3 was not looked up.

- `sbom.json` describes the built commit, with `src/hl-node/Cargo.lock` `227678dc…`. A later lock adds the missing `l1-shared` edge of
  `node115-scale-zero-caller`. No image was built with it.

## Repaired: notices that only a source header states

`collect-notices.sh` copied licence files only. Three groups of compiled files have a notice that binary copies must include, but that no
licence file repeats: xxHash and XXPH3 in RocksDB (Yann Collet, BSD-2-Clause), the C interface of snappy (Martin Gieseking, BSD-3-Clause) and
divsufsort in zstd (Yuta Mori, MIT). The script now also copies four of these source files. `tests/test_hl_node_notices_115.py` derives the
holders from the recorded list of compiled files and fails without the copies.

## Repeat

```sh
mkdir -p work
git ls-files -z -- LICENSE src rust-toolchain.toml | tar -cf work/context.tar --null -T -
for t in 1 2; do docker build --no-cache --platform linux/amd64 --network none --build-arg SOURCE_DATE_EPOCH=1704067200 \
    -t hl-node115:$t -f src/hl-node/Dockerfile - < work/context.tar; done
p=research/work-items
bash $p/RE-012-i3929-hl-node-docker-delivery/acceptance.sh hl-node115:1 hl-node115:2 "$(git rev-parse HEAD)"
bash $p/RE-012-i3929-container-trades/acceptance.sh hl-node115:2 "$PWD/work/data"     # data from its seed.rs
python3 $p/RE-012-i3929-hl-node-docker-delivery/verify.py
```

Do not run the two builds at the same time. BuildKit can share equal steps between running builds, and they would not be independent.

## Limits

- The image IDs differ. Only the binary and the notices are claimed to be reproducible.
- The binary is also not that of a build on the host, whose paths and C++ compiler are different.
- `RE-012-i3929-container-sync/acceptance.sh` no longer runs with this image: it reads orders from `webData2`, which the node now refuses
  while its state is not loaded. `container-trades` covers sync, restart and corruption.
- The notice test uses the compiled files recorded for the RocksDB crate alone. `hl-node` links the same vendored versions.
- State roots are those of this engine. Blocks come from a trusted local peer. Live networking stays disabled (RR-08).
