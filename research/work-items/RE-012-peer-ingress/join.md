# RE-012-peer-ingress — first verified batch after startup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ce7d13fb6b81029c085f87270800ad333ee67b29`. Components are
hl-node, node-runtime, consensus and ABCI. Can a named startup state
without a block digest anchor the first NV batch?

## What was missing

The [startup adapter](startup.md) published the signed state proof and
paired root. The [named verifier](named.md) required a separately known
block digest after the fork. The named file supplies a round and a state
root can be reconstructed with the EVM records. Neither is a block digest.
Treating the first advertised hash as a pin would let the sender choose it.

## Target observations

[Selected instructions and FDE rows](join-target.txt) use ELF addresses.
The [batch harness](../RE-012-node115-gossip-client-batch/README.md)
establishes the field meanings and rejection order.

* `0x4facdab` clears the byte at `rsp+0xe8`. `0x4facdd0` addresses the
  record at `rsp+0xd8`. `0x4facdd8` calls `0x5b2b500`, which calls
  `0x4fadcc0` at `0x5b2b529`.
* `0x4fadd28` compares the round before the bit test at `0x4fadd31`.
  When bit 0 of byte +0x10 is clear, `0x4fadd35` branches to
  `0x4faddb3`. This skips the previous fingerprint comparisons, including
  both 16-byte vector operations. Both successful arms reach the signed
  Block check at `0x4faddcf`.
* The parent dispatcher calls the QC checker at `0x59d6fc7`, the timeout
  checker at `0x59d7010` and the optional additional QC checker at
  `0x59d7031`. Calls at `0x595fda3` and `0x595fe9b` reach `0x595f880`.
  See the reconstructed [decision](../../../src/node115-nested-certificate-decision/src/decision.rs)
  and [stake, quorum and vote checks](../../../src/node115-nested-certificate-decision/src/verifier.rs).
  The timeout round determines the successor. The selected QC determines
  the predecessor. These differ when a round is skipped.

## Inferred implementation

All changes are marked `INFERRED #115 RE-012-peer-ingress` at the module or
option. No change to the recovered wire, quorum, consensus, hashing or
storage implementations. No matching-window or binary equivalence credit.

* Under `src/hl-node/src`, `observe.rs`, `cli.rs`, `observe/bootstrap.rs`
  and `observe/bootstrap/receipt.rs` add directory admission to
  `--verify-gossip`. Read the serialized state and complete saved
  `GreetingHash` within a shared 256 MiB budget. Derive the vote height
  from the state. Use the same chain-specific signature lists or signed
  map policy as live startup. Require the linked L1 hash. Ignore
  `receipt.json`. Missing evidence cannot select the file-only path.
* `loopback_sync/ingress/named.rs` projects the admitted byte buffer
  directly. The library caller must first apply the real signer gates.
  The CLI does that before calling `from_admitted`. Verify the named
  height, chain, signed release 115, fork, history, paired state root
  and proposer schedule. An extra operator root must agree. Rechecking
  the sidecar against the root does not recheck a subsequently modified
  EVM database. The read-only verifier never opens that database.
* `loopback_sync/ingress.rs` keeps digest equality for the engine and
  every explicit block pin. Only a checked named root strictly past
  the fork permits a certificate-derived nonzero predecessor. The first
  parent still has to match the checkpoint round. The existing NV
  receiver checks the signed block, certificates, attachments, following
  links and final commit proof before reporting a batch. The exact fork
  boundary keeps the zero predecessor. The extra root requirement and
  explicit pin policy are local safeguards.
* `observe/sync.rs` reports the parent, its source and whether startup
  proof admission ran. See the [commands](../../../src/hl-node/README.md).
  One complete batch ends native verification. Further batches may need
  execution-dependent changes to history. No forward execution or
  network-root agreement follows from this result.

## Results and limits

[macOS and Testnet](join-checks.log) contains source hashes, 157 passing
Rust tests, 16 Python checks and public observations. The
[Linux transcript](join-linux.log) records 23 passing tests across two
QEMU guests. The first used user-mode networking, authenticated Testnet
policy 16 with 92 signers, and received status heights 827363735 and
827363898. The second had only loopback. Its local replay reached
height 4 across restart. Those heights belong to separate tests.

* `tests/verify_gossip.rs` re-signs the entire following block and proof
  after changing its first parent. A corrupted vote and lost quorum
  fail at QC verification. Zero and conflicting explicit pins fail.
  The valid explicit and certificate-derived cases agree on the parent.
  A timeout at 53 with QC 52 allows block 54. Insufficient votes on the
  embedded QC reject an otherwise signed timeout path.
* Synthetic admission tests reconnect the published wire proof, reject a
  changed linked digest, signed height, pin and sidecar, and demonstrate
  that swapping the file after admission does not change the bytes used.
  Only test callbacks accept empty lists. Real CLI tests reject those
  lists, a missing proof beside a fabricated receipt, trailing bytes and
  maps without policy. No positive public signed state fixture was available.
* On public Testnet the macOS watch received advancing status. A latest
  block request returned `Peer-only request`. Both roots accepted TCP
  on 4001 but neither supplied a complete state greeting. No public
  snapshot, authenticated current Testnet release, verified public block,
  or synchronized network state resulted. The earlier unrelated
  [ABCI failures](startup.md) remain outside these focused checks.

## Reproduction

```sh
{ shasum -a 256 artifacts/node/115/hl-node; objdump --version | head -1
for addr in 4facd10 5b2b500 4fadcc0 59d6b80 595fd20 5a89540; do
row=$(grep "^0x${addr}[[:space:]]" work/index/node-115-fde.tsv)
echo "$row"
objdump -d -w -M intel --start-address=0x${addr} --stop-address=$(echo "$row"|cut -f2) artifacts/node/115/hl-node | grep -E '^[[:space:]]+(4facdab|4facdc3|4facdd0|4facdd8|5b2b529|4fadd28|4fadd2b|4fadd31|4fadd35|4fadd49|4fadd52|4fadd5e|4fadd64|4faddcf|59d6fc7|59d7010|59d7031|595fda3|595fe9b|5a895e3):'
done; }
export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0
cargo test --offline --locked -j 4 --manifest-path src/hl-node/Cargo.toml --bin hl-node --test bootstrap_gossip --test gossip_override --test offline_run --test checkpoint_extended_cross_format_115 --test checkpoint_root --test abci_state_file --test checkpoint_state_file_inputs --test client_blocks_qc_sync --test gossip_execution --test native_gossip_checkpoint --test gossip_checkpoint --test nonvalidator_startup --test cli_and_workspace --test verify_gossip --test observe_gossip --test sync_gossip --test sync_metadata --test checkpoint_evm_rocksdb_root_115 --no-fail-fast -- --nocapture --test-threads=1
python3 -B -m unittest -v tests.test_hl_node_workspace_115 tests.test_i3929_hl_node_integrated_executable_115 tests.test_i3929_hl_node_sync_and_validation_115 tests.test_node_runtime_hl_node_arguments_115
cargo build --offline --locked --target x86_64-unknown-linux-gnu --manifest-path src/hl-node/Cargo.toml --bin hl-node
cargo test --no-run --offline --locked --target x86_64-unknown-linux-gnu --manifest-path src/hl-node/Cargo.toml --bin hl-node --test verify_gossip --test bootstrap_gossip --test sync_gossip --test observe_gossip
```

The cross build repeated the [startup](startup.md) Rust 1.95.0, Zig
0.14.1, Debian sysroot and QEMU method. The source-built ELF SHA-256
is in the transcript. Its version string is reconstructed data. Each
Linux test binary ran with `--test-threads=1 --nocapture`. The guests
used an ephemeral initramfs and no port forwarding. The external run
used `--chain Testnet run-non-validator` with `--bootstrap-gossip snapshot
--dry-run` and `--observe-gossip status`. Only source builds executed.
Logs omit build warning prefixes and normalize host paths, ephemeral
loopback ports, public root addresses, terminal returns and trailing space.
