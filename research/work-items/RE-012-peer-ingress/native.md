# RE-012-peer-ingress · Verify a native EVM shard before gossip

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `8633507d40cd3c8de2f3567dc5b8de4a1cc0c2f7`. Components
`hl-node` and `node115-rocksdb-checkpoint`.

## Question

Can a user with a trusted root, named state and native EVM database
verify the checkpoint before dialing without manufacturing a cache?
The base requires a JSON sidecar for this path. Offline root inspection
already accepts a database, but opens it through a writer.

## Observations

[Disassembly](native-target.txt) records the FDE for the cache choice
at 0x38c2690 and the first 40 instructions of each of the three
constructors. GNU objdump `-wd -Mintel` on the linked target. No masks.

* At 0x38c2756 the paths diverge. One initializes absent options with
  two 0x818-byte copies. The other uses 0x810-byte copies at 0x38c27e9,
  0x38c2808 and 0x38c2827 and sets the present tags. The calls at
  0x38c2867, 0x38c2899 and 0x38c28c8 reach the tests against 1 at
  0x3c27f5c, 0x3c2851c and 0x3c2823c. A well-formed cache takes
  precedence. See the [cache study](../RE-009-node115-checkpoint-hash-cache/README.md).
* The [row and paired-root evidence](receipt.md) binds account,
  contract and storage encoding to 0x3c29090, 0x3c29210 and 0x3c29370.
  The projection uses all three records for Exchange slot 31.

## Inferred integration

The changed Rust functions or their containing modules are marked
`INFERRED #115 RE-012-peer-ingress`. No byte match or progress credit.
The original row encoders, hash implementation, wire readers, engine
and signed release checks are unchanged.

* `abci_state_file.rs` preserves cache precedence during inspection and
  translation. If absent, traverse an existing adjacent `EvmState/`
  read-only. A malformed supplied cache fails locally. The shared row
  check also handles incoming pages in `observe/bootstrap.rs`.
* For a file and an independent root pin, `loopback_sync/ingress/named.rs`
  also accepts the read-only scan. When both inputs exist, require
  agreement before gossip. This extra check is local admission policy.
  A file supplied without a root pin still requires operator trust.
* In `rocksdb-checkpoint/kv.rs`, check the directory and CURRENT
  before the binding can create anything. Use only private, quiescent
  inputs. This is not a defense against a concurrent directory swap.
  Signed startup directories still require their sidecar, proof,
  completion marker and separately checked height-specific database.

## Verification

Change types: non-ui

Proof of change: [Host checks](native-checks.log) and
[Linux x86-64 guest checks](native-linux.log). The new process test
`paired_native_shard_verifies_without_a_cache_and_rejects_stale_inputs`
uses a synthetic named checkpoint, #115 release metadata and a real
temporary RocksDB containing Ea, Ec and Es rows. It compares every
file's bytes and modification time before and after inspection and
checks that no sidecar or engine directory was created. It exercises
a wrong pin, a missing or linked CURRENT, a stale but well-formed cache,
changed data without a cache and an unsupported key. The root in this
test comes from the local projector. It cannot establish public parity.

Reproduce the focused check with

```sh
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml \
  --test verify_gossip --test state_file_cli_115 -- --test-threads=1
```

The Linux build targets `x86_64-unknown-linux-gnu` with SSSE3 and runs
in QEMU. Only the first guest has networking for Testnet status and
rejection of a stale synthetic checkpoint. The second runs with
`-nic none`. Logs replace local paths, public root IPs and temporary
loopback ports, trim whitespace and collapse repeated freeze warnings.
The active Testnet release metadata authenticates the expected fork
version. Status is unverified. The earlier [startup attempt](release-live.log)
received no accepted state greeting. No live block, checkpoint, chain
execution or captured program run is claimed.
