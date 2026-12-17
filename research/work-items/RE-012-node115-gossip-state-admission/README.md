# RE-012 · Which startup replies admit an EVM checkpoint?

Linux x86-64 node #115, component `node-runtime`. All addresses are ELF virtual
addresses in hexadecimal for `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worktree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Evidence

Change types: non-ui

Proof of change: [State requests](../../../src/node-runtime/src/connections/startup.rs)
now take the same connection from the outbound greeting through the
[checkpoint receiver](../RE-012-node115-gossip-evm-checkpoint/). The prior
receiver required a height supplied by its caller. It could begin replacing
that directory without any greeting. [The integrated test](../../../src/hl-node/tests/gossip_checkpoint.rs)
now exercises the actual listener and state request. The negative test checks
that a rejected reply leaves a published height intact and the next page unread.
The runtime and application locks include the existing ABCI component that
supplies the linked digest function.

Test results: [Offline run](validation.txt) covers two locked builds, 880
state cases per build, 384 previous checkpoint cases per build, 37 transport,
97 runtime, 21 application and 24 focused Python tests. Inventory reproduction
and catalogue validation passed. The full repository run has separate census,
missing-checkout and digest failures. No full-scope gate changes here.

Runtime logs: [Records](records.json) include the selected instructions, complete
containing FDE hashes, jump table outcomes, byte labels, corruption controls
and earlier checkpoint comparisons rebuilt with the new dependencies.
[Traces](cases.txt) are for rebuilt Rust on loopback with synthetic evidence.
Only static reads of the authenticated node were used. No private keys,
public networking or chain actions.

## Observations

* At 2ad7c9c the byte at +54 goes both to +78 and +217. The group at +55
  goes to +218. A zero word starts at +215. Four copies at 2ad7d9e, 2ad7dfa,
  2ad7f46 and 2ad7fd5 put these fields into the input at +a80. Relative
  to that input, +1ef becomes +1e8 and +1ed becomes +1ea. The writer at
  2b6846e takes the three-byte request from +1e8.
* The same selector drives the five or sixty second constant and the
  1,000 or 4,000,000,000 limit. 2b68784 supplies the reader and 2b68885
  supplies the decoder. The original +78 selects the response mode via
  the stack at +20 and R12B. The runtime accepts an already connected
  stream, keeps tighter local limits and leaves scheduling to its caller.
* The table at 60c07c dispatches the six response tags. The state record
  contains a byte vector, height and hash on the wire. Its return layout
  at 2ceb209 holds vector words, a 128-byte hash record and height at +98.
  The decoder, stream helper and startup caller move the record through
  multiple split copies. 2ad84cb copies it from +120 to +1c8. The table
  at 603fac selects the handler. This traces the sources on this path
  beyond the [direct accesses](../RE-005-node115-block-fill-writers/).
  It makes no inference about other uses of these overlapping frame slots.

| Wire tag | State-request result | Debug tag |
| --- | --- | --- |
| 0 | inspect the inner hash | |
| 1 or 3 | PeerInconsistentGreeting | 37 |
| 2 | PeerNoQuorumL1Hash | 36 |
| 4 | PeerFull | 33 |
| 5 | PeerRateLimit | 35 |

* [Byte provenance](lanes.py) follows the disjoint shifts, overlapping
  loads and stores, ORs and vector copies on the selected normal paths.
  Nonzero octets in the layout record identify first digest 1–32, last
  digest 33–64, list descriptors 65–112, vector words 113–136 and height
  137–144. Zero marks untracked fields. The copy definitions, aliases,
  successful helper results and normal ABI preservation are explicit
  assumptions. This is a projection of selected instructions.
* In hash variant 0, the first digest precedes two list reads via 232cfe0.
  Their element reader consumes two groups of four u64s and one recovery
  byte. The last digest follows. 2ad87fc receives height and the first
  digest. 2ad8842 and 2ad8864 check the two lists in order and a false
  result at either call selects 3d. The second call requires first success.
  The first and last hashes reach +4a0 and +4c0.
* In variant 1, 27392f0 returns the first digest after two transformed
  collections. The second digest follows at +60. The caller prepares
  the collections and invokes 56471b0 via 64e7370. It too passes height
  and the first digest to 38d2920. Its 44 arm selects +4a8 and +4c8.
  Both observed rejection stores use 3d. Variant 2 bypasses both routes
  and retains 37. Labels come from the debug table at 9287d4.
* The paths converge at 2ad8cdb. The first digest goes to +4e8, the last
  to +508. At 2ad8dc1 the record contains state pointer, length, address
  of the last digest and address of height. [The helper analysis](../RE-008-l1-hash-input-115/)
  establishes BLAKE3(BLAKE3(state) || last), with no separate height
  input. Both 16-byte comparisons must match. Failure selects 3b. Success
  reaches 16929b0 and 2bacad0, the configured hyperliquid_data/evm_db_hub_slow
  home and selector 2, before the checkpoint lifecycle.

## Tests and limits

The [probe](probe.rs) creates independent frames and hashes with the cached
blake3 1.8.5 reference. Each row lists outer and inner tags, size, height,
gate bits, byte mutation, framing case, group, quorum and storage events,
outcome and next frame. Mutations 1–32 affect the first hash, 33–64 the last
and 65–96 the state. Framing cases 1–3 truncate, exceed the limit by one
without allocating the body, or append bytes. L and R are list decisions,
M the map decision. D, O, C, F, M after the separator denote directory
probe, open, compaction, file probe and marker write. Frame 1 is Done,
99 the following frame. [The verifier](verify.py) checks the decisions
from the decoded tags and branch directions, including four polarity
controls and thirteen changed displacements on private instruction copies.

The new dependency changes object and symbol hashes. The original checkpoint
verifier rejects the new metadata. The recheck records the new identities
and requires identical rebuilt bytes, relocation masks, target hashes and
comparison results for all four old functions. There is no new byte credit.
The callback currently owns actual trust decisions, signature checks and
map normalization. Restored-state validation and the join occur later.
This packet does not establish async cancellation, logging, malformed map
semantics, full-node behavior or linked identity.

## Reproduce

Use Bash at the repository root with the cached reference dependency and
[allocator build](../RE-012-node115-gossip-evm-pages/). Run the two build
directories independently.

```bash
set -e
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-state-admission
a=research/work-items/RE-012-node115-gossip-evm-checkpoint
export TMPDIR=/dev/shm CARGO_BUILD_JOBS=2
bash research/work-items/RE-012-node115-gossip-evm-pages/build.sh "$d/evm-pages-clean"
for n in 9 10; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
    CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
sed -e "s|^p=.*|p='$a'|" -e 's/7 8/9 10/' "$a/link.sh" > "$d/link-retained.sh"
bash "$d/link-retained.sh" "$d"
python3 -B tools/l1_hash_input_115.py --check
python3 -B "$p/verify.py" "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR="$PWD/$d/target"
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime --test gossip_checkpoint
```
