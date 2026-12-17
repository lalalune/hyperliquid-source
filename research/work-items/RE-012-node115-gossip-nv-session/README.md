# RE-012 · How do transactions on a live stream become block attachments?

Component `node-runtime`, Linux x86-64 node #115. All addresses refer
to `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[Offline validation](validation.txt) records the source revision, hashes,
tool versions and tests.

## Evidence

Change types: non-ui

Proof of change: [NvSession](../../../src/node-runtime/src/peer_sync/session.rs)
consumes frames after [the greeting](../RE-012-node115-gossip-outbound-candidates/).
It decodes a [metered prefix](../../../src/node115-client-block-success/src/lib.rs)
and holds the transaction owners for one peer. A block with no explicit
attachments can now use those owners before [bootstrap](../RE-012-node115-gossip-nv-bootstrap/).
The [application test](../../../src/hl-node/tests/gossip_batch.rs) fetches
the missing parent over loopback and checks that both explicit and cached
transactions still reach signer verification before any publication.

Test results: The [Rust comparison](../../../src/node-runtime/tests/nv_session.rs)
passed 191 sequences with 916 transactions and 556 separate prefix probes.
It also passed a 100,001-key eviction test and an oversized-frame test.
Fourteen independent branch or conditional-move inversions changed the
observations. Two fresh release builds had equal code objects and six
equal test executables. Metadata and the whole archives differed.
119 runtime, 28 application, 20 standalone decoder and six standalone
store tests passed, along with 105 selected Python tests. Earlier runtime
and release runs found two stale TCP diagnostics, corrected below.
An earlier broad repository run had unrelated failures. The packet and
catalogue checks needed retries while other evidence was changing.

Runtime logs: [Offline output](validation.txt), [frame bytes](bodies.tsv),
[decision and ownership rows](decisions.tsv), [decoder probes](prefix.tsv)
and [instruction bytes, FDEs, control results and hashes](records.json).
Only reconstructed Rust used loopback. No captured execution, public
network, key material or chain action was involved.

## Observations

* The producer at 5a806f0 supplies 10,000,000 at 5a80918. The 20.0
  constant at 459b70 reaches the duration conversion via 5a80a26.
  5a80cb9 polls the frame reader, with a pending result leading to
  the deadline poll at 5a80cf5. At 5ab4bfe equality is admitted.
  The over-limit path at 5ab4cf2 and 5ab4d52 combines the literal at
  93c5c4 with the length and maximum using 449e2b. The descriptor
  format at 445e7d is separate. The RPC and EVM tests now require the
  observed no-descriptor wording, including both decimal values.
* 5a80de7 calls 5860bb0 with the frame pointer, size and decoder budget.
  The observed path runs through 4e49490 to 4eff5f0. U32 tag zero reads
  a Block then an optional shared attachment vector. Tag one calls
  5824b60, which reads a U64 length, charges it, checks remaining
  bytes and builds a byte vector. 4eff692 selects a null first word
  for a transaction. Other tags produce error 5 with the type at
  919611 and range at 451270. The decoded pair reaches 5a80ede even
  with unused bytes. A decoding failure takes 5a80df4 to 5a80f35.
  The tests compare shortfall counts, both integer type fields and
  rejected enum names and values. They compare the tag for the other
  failures, including the invalid timestamp with format at 448063.
* On successful reconnection 5a860fa clears the pending count, then
  releases both owners of each stale pair. 5a8614d initializes two
  empty descriptors and 5a86194 writes 100,000 at offset 168. The
  previously sent round survives at 110. 5a861b3 calls 5964590 with
  1,000 and a location in nv_stream.rs at line 199, column 44.
* On a null first word 5a8729e enters the transaction path. Update and
  finalization via 64e0148 and 64e0150 hash only the raw bytes. The
  scalar permutation is reached through 64ecb70. Each digest was also
  computed independently in Python. With the optional writer absent,
  5a887d0 selects 5a88954, which increments the owner before the map
  insertion at 5a88977, line 225, column 47.
* 57e69b0 calls 4dccbc0. Its flat lookup uses 57f5ee0. On a new
  key with more than 63 prior entries, 4dcccc7 falls through toward
  515a590. The subsequent lookup in 4fad710 can traverse tree nodes
  with a count at 1c2, owner array at 168 and children at 1c8.
  A repeat replaces the value while retaining the FIFO position.
  New insertions compare the order length with the descriptor limit
  at 57e6c16. The removal calls target 4ddd570. The Rust
  [store](../../../src/node115-rpc-store-fifo/lib.rs) uses a BTreeMap
  throughout and retains the order independently.
* Only after insertion does 5a88999 test closure. The open path calls
  581b0c0 with the original pair. The closed path releases it through
  5a516f0. Both converge at 5a87d03 and request a wake at 5a87d40.
  The test records publication success separately from the cached owner.
* For a Block the selection at 5a872db and 5a8749d takes the additional
  quorum certificate when present. The comparisons at 5a874b9 and
  5a874c6 precede the old-round test. A mismatch carries both pairs
  to the assertion at 5a88b19, nv_stream.rs line 237, column 37.
  Rust exposes this as a separate error. Matching blocks continue to
  the earlier parent and gap logic. The inputs include old and future
  rounds, saturation, repeated and absent hashes, explicit empty
  attachments and transaction lengths across Keccak rate boundaries.

## Scope of the comparison

[consumer.py](consumer.py) uses the earlier delivery and bootstrap
fixtures. It interprets static x86 instructions on synthetic memory.
[inputs.py](inputs.py) indexes frames from zero, lists closed sink
indices and records each selected cache owner by its original input
index. The final frame of each sequence is the Block. The interpreter
records each native lookup and checks the bytes in the resulting
attachment rows on hits. The Rust comparison checks the transaction
digests, sends, owner lifetimes, first missing hash, block outcome,
pending count and retained round. The separate prefix trials reset the
producer each time. Loopback reuses a socket to supply independent
frames, including after errors, without inferring a retry policy.

The fixture selects the ordinary TLS path, supplies completed frame bytes
and observes the pair at the broadcast call. It selects the reconnect
path once, then supplies the observed pairs in sequence after the
channel constructor arguments have been checked. It intercepts wakeups,
publication, assertion and reporting boundaries. It stops a gap at the
first RPC descriptor. Clock, allocation and owner fixtures retain
extra references to avoid destruction of inspection data. An initial
flat-map-only observer failed on promoted trees and zero-byte reads
required allowing a dangling empty pointer. The final observer handles
both and checks every live key against the owner bytes. Reduced limits
0 to 5 are explicit synthetic descriptor changes after checking the
actual 100,000 constant. The full-capacity eviction test runs in Rust.

The caller supplies the read deadline and execution sink. The comparison
excludes timing races, broadcast lag, optional writer output, the full
destructor graph and actual scheduling. No target-byte normalization,
code identity, dependency or relocation closure, whole-node match or
milestone change is claimed.

## Reproduce

Run from the repository root with cached inputs and fresh build directories.

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-nv-session
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/verify.py"
for n in 39 40; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
        CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
        cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
for pkg in node-runtime node115-client-block-success node115-rpc-store-fifo; do
    cargo +1.95.0 test --offline --locked --manifest-path "src/$pkg/Cargo.toml"
done
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib \
    --test cli_and_workspace --test gossip_override --test e2e_node_runtime \
    --test gossip_checkpoint --test gossip_batch
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

