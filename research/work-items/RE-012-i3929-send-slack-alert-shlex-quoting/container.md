# RR-07 container refresh for the shlex lock edge

- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit built: `585dbfbc23ba739b9da632bb25742b91f0244049`, from a clean
  `git worktree` so that both trials read the same `src/`.
  - `src/hl-node/Cargo.lock`: SHA-256 `227678dc10e728e1b6de0ffbce6cb5d750189cc22bac5f11e1eb2d56d1104dd4`.
    It has 442 packages and 0 `registry+`/`git+` sources. Its one change from
    the [RR-07 packet](../RE-012-i3929-rr07-rocksdb-openssl-container/README.md)
    lock is the `"shlex 1.3.0"` edge under `node115-db`.
  - `src/hl-node/Dockerfile` (`fef5232d…`) and `src/hl-node/collect-notices.sh`
    (`e0686a8a…`) did not change.

No captured executable was run. Both builds and every container used
`--network=none`.

[container-build-trial1.log](container-build-trial1.log) and
[container-build-trial2.log](container-build-trial2.log) are raw
`--progress=plain` logs, with ANSI colour removed. Each comes from
`docker build --no-cache --network=none --platform=linux/amd64 --build-arg
SOURCE_DATE_EPOCH=1704067200` (Docker 29.7.0), and both exited 0.
[container-acceptance.log](container-acceptance.log) is the unchanged RR-07
`container-acceptance.sh`, run on `hl-node-rr07:shlex1` and
`hl-node-rr07:shlex2`. It ended with `CONTAINER_ACCEPTANCE_PASSED`.

| check | result |
| --- | --- |
| `/usr/local/bin/hl-node` in both images | `87eae0a78f4f6988c0cf18b5379b594edad9315c9263c91527e76b71979b0bf0` (byte-identical) |
| image IDs | differ, as before: `sha256:6d6008d7…13d9`, `sha256:87d6a9c5…a9b4` |
| linkage | same 7 `DT_NEEDED` libraries, `ldd_unresolved=0` |
| `/usr/share/doc/hl-node` | 64 vendored package notice sets, 0 missing (63 before). The new one is `src/node115-db/vendor/shlex-1.3.0` with `LICENSE-MIT` and `LICENSE-APACHE`, now a runtime dependency. |
| boots | fresh `/health`/`/info`/`/evm` 200 and exit 0; restart with native `EvmState`; `SIGKILL` 137, then a clean restart |
| negative control | corrupted `checkpoint/0/lt_hashes.json` refused, exit 4 |

The binary copied from `hl-node-rr07:shlex1` is the one `cli.sh` ran in
[offline.log](offline.log).

The live-lock pin moves from the RR-07 packet's MANIFEST to this packet's. The
RR-07 packet's own records stay as they were for its source commit
`cb67a97b623`. RR-08/09/10 are unchanged. No live network was contacted.

This packet no longer pins the live `src/hl-node/collect-notices.sh`. The script gained four source notices
([docker delivery packet](../RE-012-i3929-hl-node-docker-delivery/README.md)) and `tests/test_hl_node_notices_115.py`
checks it. The records here stay as they were for the script `e0686a8a…`.

It also no longer pins the live `src/hl-node/Cargo.lock`: other crates add edges to that file. The lock built here is `227678dc…`.
