# RE-012 · Integrated `hl-node` executable with RocksDB and OpenSSL (RR-06)

- Component: `src/hl-node`; issue #3929, release requirement 6.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source: commit `0b5f178f3a7ba3b4f90f0099476e81cb0bdd766a`.
- Status: delivery check of existing reconstructions. It has no new target observation and requests no gate. The captured node was not run.

## Question

`src/hl-node` changed in 109 commits (merges excluded) since the previous run (`cb67a97b62`, 442 packages, 881 tests). Does the integrated node still
build offline, pass its tests, start, restart and refuse bad input?

## Result

Yes. [acceptance.json](acceptance.json), [runtime-acceptance.log](runtime-acceptance.log) and [tests.log](tests.log) hold the results.

| Check | Result |
| --- | --- |
| Release build, `--offline --locked`, empty `CARGO_HOME` and target directory | 443 packages, 0 external sources, 898 s with 8 jobs on a busy shared machine |
| Release test suite | 146 binaries, 1,093 passed, 0 failed, 0 ignored; doc tests were not run this time |
| Shared libraries (`DT_NEEDED`) | the 7 of #115, in another order |
| `.comment` | the rustc 1.95.0 and LLD 22.1.2 stamps of #115 |
| Loader policy | PIE, RELRO, BIND_NOW, NX stack, RELA PLT and no RELR, as in #115 |
| Command line | `--version` is that of #115; 14 of 14 subcommands answer `--help` and `--version` |
| Bad options and gossip files | 6 of 6 refused, with exit code 2 or 4 |
| Start, restart and restart after SIGKILL | same state root; `/health`, `/info` and `/evm` answer; `POST /shutdown` exits 0 |
| Corrupt `lt_hashes.json` | refused with exit code 4 |
| `/evm` request that declares 2,097,153 bytes | refused with 413 |

The `clang version 22.1.0-rc2` stamp is also present. It comes from the prebuilt `compiler_builtins` of Rust 1.95.0, so it says nothing
about the compiler of the C++ code, which was GCC 13.3.0 here.

The build of the test binaries was stopped once by a one-hour job limit and resumed in the same target directory. The build of `hl-node`
itself ran once, from an empty target directory.

The size check used to declare 1 MiB + 1 byte. Since `e79a3495b7` the node has the 2 MiB limit of #115, so such a request is allowed, and
the node answered 408 because no body followed. `record.py` now declares 2 MiB + 1 byte.

## Method

[run_tests.sh](run_tests.sh) runs six test binaries at a time. Each has its own network namespace with only a loopback device, so fixed
ports cannot clash and no test can reach a network. [record.py](record.py) runs the lifecycle and writes the evidence.

```sh
export CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR=$PWD/work/rr06; m="--offline --locked --release --manifest-path src/hl-node/Cargo.toml"
cargo +1.95.0 build $m --bin hl-node
cargo +1.95.0 test $m --no-run --message-format json-render-diagnostics > work/rr06.json
p=research/work-items/RE-012-i3929-hl-node-integrated-executable
$p/run_tests.sh work/rr06.json work/rr06-tests 6
python3 $p/record.py work/rr06/release/hl-node BUILD.json     # the "offline_build" object of acceptance.json
python3 $p/verify.py --self-test
```

## Limits

- `.text` is 17,804,032 bytes against 83,719,936 in #115. This is not a claim of binary equivalence.
- The restarts here are at height 0. Restarts with blocks and orders are covered by the test suite (`checkpoint_kill`, `market_restart`
  and `ledger_restart`).
- The state root covers this engine's own encoding and cannot be compared with a root of #115. Live networking stays disabled (RR-08).
- The version text is that of #115. It does not identify the commit of this build.
