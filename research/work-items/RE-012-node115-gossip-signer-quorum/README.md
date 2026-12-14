# RE-012 · Who counts toward the two startup signer lists?

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Virtual addresses below refer to `artifacts/node/115/hl-node`.
Base commit `043140db1f03cf49f10d462436a5f385ad28abb3`, with the
working-tree source and lockfile hashes in [validation.txt](validation.txt).

## Evidence

Change types: non-ui

Proof of change: [state_signature_quorum](../../../src/node-runtime/src/connections/quorum.rs)
gives the startup receiver concrete chain-specific checks for the two
signature lists, using the consensus verification context. The
[application test](../../../src/hl-node/tests/gossip_checkpoint.rs)
confirms public recovery succeeds for its fixture. A list containing that
unlisted signer three times plus an invalid signature still fails before
any checkpoint creation or EVM frame read. Ordered rejection and both
gates' message inputs are covered by the [vote comparison](../RE-012-node115-gossip-vote-hash/).

Test results: Two independently built runtime libraries passed the
[signer tests](../../../src/node-runtime/tests/gossip_signatures.rs).
The [interpreter](policy.py) visited 2,054 instruction addresses in
3,397,742 steps over the fixtures and setup. The Rust comparison checked
all 1,521 cases, including the decision, number of recovery calls and
their order, failure count and first failed row. Each of 13 altered
conditions or operands changed the decision. The local panic is a
separate case. All 100 runtime and 23 selected application tests passed.

Runtime logs: [Offline log](validation.txt), [comparison inputs and expected
outputs](cases.tsv), [FDE hashes, raw instructions and control results](records.json).
The captured program was never started. No signing, private keys or public
networking. Only the synthetic checkpoint test used loopback.

## Observations

[State admission](../RE-012-node115-gossip-state-admission/) calls the
first list at 2ad8842 through 64e0ad0. A false result at 2ad884a skips
the second call at 2ad8864 through 64e0af0. For both, the record stride
is 72 bytes. Each call at 1506f1e or 15077d4 receives a signature pointer
and the 32 bytes of the [vote message](../RE-012-node115-gossip-vote-hash/).
The common slot 64e0ad8 resolves to [1536a90](../RE-010-node115-action-public-recovery/).
Its result discriminant 1 denotes failed recovery. Otherwise the next 20
bytes form the address compared using memcmp. Each loop uses one tree
for membership and another for unique hits. A second occurrence of a
member reaches 1507257 or 1507784 without insertion or error.

| Chain | First list at 1506e40 | Second list at 1507680 |
|---|---|---|
| Local (0) | Panic before processing any row | 1 of 5 if invoked separately |
| Sandbox (1) | 2 of 2 | 1 of 5 |
| Testnet (2) | 2 of 2 | 1 of 5 |
| Mainnet (3) | 3 of 4 | 1 of 2 |

* 1506e69 calls 14cd400 through 64e00c8. Its table 46459c selects
  14cdae1, 14cd42a, 14cd664 or 14cd544 respectively. The local arm
  references the text at 464c0d. For the other arms the interpreter
  follows the immediate operands, 20-byte comparisons and inserts.
  The count at stack +138 is the distinct accepted count. The count
  at +158 is the number of eligible keys. 1507576..1507591 uses full
  unsigned products and the strict comparison 2 × eligible < 3 × accepted.
* The second check selects 64dfff8 for chain 3 or 64e0000 otherwise.
  Their addends 64efc80 and 64efcb0 refer to [builders 14c4570 and
  14c4020](../staking-listed-set-btree-115/). Both initialize +18 to
  one. The filtered set passes through 15b55f0 at 1507d5c and into
  14c2d90 at 1507d6e. This counts the intersection at 14c2e32 and
  tests it against +18 using setae at 14c32e6. Exact address bytes
  for each chain are stored under tables in records.json.
* Missing members and bad recoveries both increment a saturating count
  and keep the first failed signature. After the full scan the log
  sites 15073fd and 1507c8e use the same template at 439974. The
  interpreter checks both the indirect count and the first signature
  pointer in the formatter arguments and records one warning for a
  nonzero count. No count can overflow for an addressable slice of
  72-byte records. Duplicate listed signers do not increment the count.

## Implementation and comparison

The independent Rust check uses fixed arrays and a presence bit per
eligible address. Its result exposes the count and first failed index.
The bool adapter consumes the quorum outcome. Rendering the timestamp,
error object and logging destination remain open. The public recovery
call uses the existing nested-certificate wrapper and the consensus
curve implementation. Only a direct dependency on the already locked
wrapper was needed in the runtime.

The interpreter uses the existing staking_listed_set115 SetRun for
allocation, free, copies, memcmp and panic boundaries. It reads the real
builders, insert, extraction and comparison paths from the ELF with
the lazy sets preinitialized by those builders. Recovery inputs are
checked, with outcomes injected at 1536a90. Error construction, destruction,
time and formatting are stubbed. The comparisons include all subsets of
the selected sets, foreign members, duplicates, failures, single-byte
changes at every position and 65 repeats. A first scratch run placed
the longest input across the allocator arena. The retained run uses a
separate region and validates each complete signature at its expected
address. No captured-process memory is used.

The fixed catalogue totals test blocked validation of the shared
1536a90 dependency. Its expected values excluded the one 1,247-byte
wrapper and ten dependencies totaling 595 bytes already registered
under action-wire. The companion census test already counted them.
Rechecking the manifest, linked comparisons, 870 recovery traces and
the exact registry delta allowed the two stale totals to be corrected.
No new byte claim, owner transfer or registry change for this packet.

## Reproduce

Use Linux x86-64 with the versions in validation.txt and the repository's
offline cache. From the root, with fresh release target directories, run

```bash
set -euo pipefail
p=research/work-items/RE-012-node115-gossip-signer-quorum
d=work/runtime-gossip-115
mkdir -p "$d/offline-home"
python3 -B "$p/evidence.py"
for n in 15 16; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
        CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
        cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib \
    --test cli_and_workspace --test gossip_override --test e2e_node_runtime --test gossip_checkpoint
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

This is a decision comparison. No raw or normalized compiler match is
claimed and no masks are applied. The two prior regression probes cover
message binding and ordering, and the curve call has separate public
fixtures. No live trusted signatures were created. Full control-flow,
dependency, exception, data and relocation closure has not been shown.
The repository-wide test run failed as detailed in validation.txt.
No progress gate is requested. Which address and signature entries does
56471b0 retain before its floating-point comparison at 5647486?
