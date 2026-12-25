# RE-012-peer-ingress — can hl-node read a peer before checkpoint restore?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Components `node-runtime` and `transport`. Integration base
`2fa41af074379a164f76d22bfc6079c9053df532`. Public node guide at
`upstream/node` commit `405cc08b17a727ee51b0f9128918955a84439915`.

The later [checkpoint follower](sync.md) adds a separate opt-in sync mode.
The [named checkpoint verifier and one-hop discovery](named.md) extend
that work. The [startup adapter](startup.md) requests a signed snapshot and
checks the paired state before publication. The [first batch after startup](join.md)
uses that proof again to admit a named checkpoint. The [integrated follower](integrated.md)
checks the version now held in the state root and retains upstream shard
restoration. The results below describe the initial read-only mode.

## Scope

The ordinary non-validator process stops before the gossip listener.
Its loopback follower requires local state and serves local claims. Enabling
external peers there would expose a different trust model. The inferred
entry point in `src/hl-node/src/main.rs` and `cli.rs` dispatches to
`observe.rs` and `observe/callbacks.rs` before opening an engine. It uses
the reconstructed handshake and message types without a stake snapshot.
Every output record has `verified=false`. No keys, validator actions,
relay, checkpoint download, engine or data directory are involved.

## Observations

[target.txt](target.txt) contains GNU objdump records from the ELF, in linked
virtual addresses. The FDEs bound the disassembly. They are not a function
coverage claim.

* At `0x5645b5b` the immediate is `0xa5a0f936ca85e70d`. The store at
  `0x5645b65` writes the two IPv4 addresses in that byte order in memory.
  The preceding `0x5645b34` writes a separate Sandbox address. The Testnet
  path uses the existing `GossipStartup::resolve` to keep these distinct.
* The call at `0x5a856d1` enters the [live connector](../RE-012-node115-gossip-outbound-candidates/README.md).
  The NV [reader](../RE-012-node115-gossip-nv-reader/README.md) sets
  `0x989680` at `0x5a80918`, loads 20.0 from `0x459b70` at `0x5a8095e`
  and calls `0x5ab4390` at `0x5a80cb9`. The new reader shares one
  deadline across the five-byte header and the entire body. The transport
  separately caps wire bytes, LZ4 output and decoder charge at 10,000,000.
* Admission and periodic checks at `0x2ad17db` and `0x2ad42b3` both call
  [verify_peer](../RE-012-node115-gossip-verify-peer/README.md) at
  `0x2ae0920`. This explains why accepting the outbound TCP connection
  alone cannot establish live ingress. The return check asks for Peers
  on 4002 and connects to 4001. The opt-in responder exposes only an empty
  peer list to the selected address. It drops the second connection.
* [RPC and stream records](../RE-012-i11360-client-records-between-processes/README.md)
  and [live splits](../RE-012-i11360-live-stream-dialer/README.md) contain
  the raw socket frames. The status reader has FDE `0x5aabd20..0x5aabf7a`.
  The RPC request uses tag 2. The live greeting requires response tag 3.

## Inferences and limits

The local CLI switches, output schema, watch interval, optional listener,
root-only selection, one-round query and bounded stop policy are inferred
integration code. None is claimed byte-identical. The public peer can lie
about its chain, progress, fork, or data. A reported hardfork version and
the capture release index are different fields. No consensus verification,
catch-up, signature admission, state replay, persistence, binary masks,
helper closure, byte-window or acceptance credit is claimed. The next
step is successful admission on a reachable host and comparison to an
independently trusted checkpoint with the matching stake and proposer history.

## Reproducing the observations

Use the repository root. Only the source tree is compiled. The target is
read as ELF data. The filters below retain entire instructions at the
calls and constants being checked. No bytes are masked.

```sh
make doctor
make verify
make index fde-index
make reproduce
{ shasum -a 256 artifacts/node/115/hl-node; objdump --version | head -1; head -1 work/index/node-115-fde.tsv; for addr in 2ad0db0 2ae0920 5644fd0 5a806f0 5a82670 5aabd20; do
row=$(grep "^0x${addr}[[:space:]]" work/index/node-115-fde.tsv)
echo "$row"
objdump -d -w -M intel --start-address=0x${addr} --stop-address=$(echo "$row" | cut -f2) artifacts/node/115/hl-node | grep -E '^[[:space:]]+(2ad17db|2ad42b3|2ae0b47|2ae10c2|5645b34|5645b65|5a80918|5a8095e|5a80cb9|5a856d1|5aabd20|5aabf16):|0xca85e70d|0xa5a0f936'
done; objdump -s --start-address=0x459b70 --stop-address=0x459b78 artifacts/node/115/hl-node | sed 's/[[:space:]]*$//'; } > work/observed-target.txt
diff -u research/work-items/RE-012-peer-ingress/target.txt work/observed-target.txt
python3 -B research/work-items/RE-012-i11360-live-stream-dialer/verify.py --self-test
python3 -B research/work-items/RE-012-i11360-client-records-between-processes/verify.py --self-test
```

[Wire checks](wire-checks.log) cover 11 identical live rows and 28
identical RPC rows. Four further RPC cases close without a response.
Five negative controls are included. The fixtures in
`src/hl-node/tests/observe_gossip.rs` use these packets directly.

## Evidence

Change types: non-ui

Proof of change: The base rejected `--observe-gossip`. With the inferred
dispatch, the same non-validator process can read the status RPC on 4002
without opening a database. The stream requires a successful live greeting
on 4001 and at least one decoded payload for a count of one. The tests
check both broadcast groups, fragmented and compressed records, size
limits, bad greetings, key rejection, chain mismatch and `--dry-run`.
Linux also exercises failover, source filtering, reconnect and the local
reconstructed listener.

Runtime logs: [live.log](live.log) contains a redacted subset of the
authorized source-built runs. The first attempts used explicit roots
and intermediate builds. The final Testnet run used the #115 defaults
in an empty working directory. No captured executable was launched.
The peer rejected the one-round RPC as peer-only. Both Testnet sockets
connected but timed out during the greeting. No successful callback was
logged. This is consistent with unreachable inbound ports. It does not
establish what the remote peer did. Status polling works independently of
that admission step.

For the commands below, set `bin` to the absolute path of the **source-built**
executable. Use a fresh working directory. The operator must explicitly
authorize the network checks. The optional bind must be an address on the
local host. The watch command continues until stopped.

```sh
"$bin" --chain Testnet run-non-validator --observe-gossip status
"$bin" --chain Testnet run-non-validator --observe-gossip latest
"$bin" --chain Testnet run-non-validator --observe-gossip 1 --gossip-bind "$local_ip"
"$bin" --chain Testnet run-non-validator --observe-gossip watch
```

Test results: [checks.log](checks.log) records the test outputs and
source digests. The commands below ran on macOS arm64 using Rust 1.95.0
with Homebrew GNU binutils on PATH. Dependency warnings are omitted.

```sh
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$PWD/work/target-native" LIBCLANG_PATH="$(xcode-select -p)/Toolchains/XcodeDefault.xctoolchain/usr/lib"
cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --bin hl-node
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml -j 4 --test observe_gossip --test cli_and_workspace --test gossip_override --test offline_run --test client_blocks_qc_sync --test gossip_execution
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml -j 3 --test local_run_option_values --test pending_run_values --test dry_run_data_dir_readonly --test gossip_batch --test gossip_checkpoint --test native_gossip_checkpoint --test gossip_ring_validation --test e2e_node_runtime --no-fail-fast
```

The Linux x86-64 debug build and loopback tests ran with Docker Desktop
emulation, using `rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1`.
Use read-only mounts for `src` and `research` under `/build`. Run the
following from `/build` with Docker networking disabled.

```sh
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR=/build/target CARGO_BUILD_JOBS=6
cargo build --locked --offline --manifest-path src/hl-node/Cargo.toml --bin hl-node
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test observe_gossip --test cli_and_workspace --test gossip_override --test offline_run --test client_blocks_qc_sync --test gossip_execution --test live_stream_processes --test live_stream_exit --test client_records_processes --no-fail-fast
```

The tested source is `cb707009a15584723f362cec5024c427f63ed77a`.
All 72 selected macOS tests passed. The Linux run passed 46 of 47.
The existing `client_records_processes` test helper received EINTR in
`TcpStream::peek` at `tests/node_processes/mod.rs:291`. The entire
five-test target passed on a serial retry without changes. Both results
are retained. A final serial run of all nine Linux test targets passed
all 47 tests, including the six observer cases. Use the same full Linux
command above with ` -- --test-threads=1` appended.

```sh
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --test client_records_processes -- --test-threads=1
```

For the public Linux check I copied only `/build/target/debug/hl-node`
out of the build container into `work/observe/hl-node-linux-amd64`.
The source executable has SHA-256
`516eafea96124db786628e07cc23b9daa4a752db2560e3abafce307ce61a37b8`.
The commands ran from the repository root. Substitute `watch` for
`status` to poll until interrupted.

```sh
docker run --rm --platform=linux/amd64 --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --user 10000:10000 -e HOME=/tmp --tmpfs /tmp \
  --mount "type=bind,src=$PWD/work/observe/hl-node-linux-amd64,dst=/usr/local/bin/hl-node,readonly" \
  -w /tmp --entrypoint /usr/local/bin/hl-node \
  rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 \
  --chain Testnet run-non-validator --observe-gossip status
```

### Repository checks and remaining failures

`make doctor` reported analysis ready and exact rebuild unavailable.
`make verify` passed after restoring the original `live_stream.rs` and
refreshing only the source hash of `main.rs` in five local RE-012-i3929
manifests. No captured bytes or wire records changed. `make reproduce`
matched both inventories. The existing catalogue was stale from the DEX
registry onward. `make catalogue` regenerated the tables and
`make catalogue-check` passed. The generated changes include pre-existing
registry drift. No component gates, byte windows or progress inputs
were added or modified for the observer.

`make test` was stopped during file 101 of 6,284 after six failures.
Two checks succeeded separately with the FDE index or an ELF toolchain.

```sh
python3 tools/run_tests.py --only test_abci_closure_115.py
# In the offline Linux build container with the target mounted as read-only data
python3 -B -O research/work-items/RE-009-i3923-abci-field-serializers-wave1/verify.py --self-test --rebuild
```

Three assertions in `test_abci_call_target_closure_115.py` still disagree
with the inventory. Its SHA-256 is
`ba2a04efe7b582eed3e69275cc5376e31a256ed42d303b5f35ecd6448954ef18`
and the stored closure expects
`d2e7fc80e9f11fa7840a7629b8cf1eaf951304c9a7898fcfd5bb1c83813b2e02`.
The ABCI relocation check in `test_abci_i3923_relocations_115.py` also
reported 992,229 non-relocation bytes versus 992,225 equal. Those
inputs and checks are unchanged from the integration base.
