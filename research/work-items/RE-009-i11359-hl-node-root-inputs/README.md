# RE-009 · #11359 · Missing #115 root inputs in hl-node

Storage and ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The tested source base is `cdadc504fd1323d78b0ff24a945f6b847a234ba8`.
Main at `18f4691b7180dcc962889c0f3e962ed9080127b3` has the same capture and
compact visitor code. The existing local root API remains unchanged. No new dependency,
source attribution, byte match or gate change.

## Which positions can a caller actually inspect?

The engine's local root covers its block history, EVM data, three sample
leaves and optional ledger. Those indices have local meanings. Even a
successful local checkpoint restore cannot establish a #115 slot outcome.
For example, the local bridge leaf at index 4 does not supply the native
`bridge2` subtree at index 8. Index 4 belongs to `funding_distribute_guard`.

The new Rust module exposes two separate entry points.

- `NodeEngine::node115_root_report()` reads the local height and reports all
  59 missing inputs, including after applying a block and restoring a checkpoint.
- `Node115RootReport::from_compact_exchange(image, height)` uses the existing
  [compact visitors](../../../src/node115-abci/src/abci_hash/compact_exchange.rs)
  on a caller-supplied, materialized 0x42c8-byte Exchange image before startup
  rewriting. It binds 13 rows at the original indices and names the other
  46 positions as missing. It propagates size, height, tag, flag and limit
  errors from the existing decoder. This is a separate input source with no
  association to an engine, even at the same height.

`slots()` yields the index, name and optional capture. `missing_slots()`
selects only unavailable inputs. Formatting the report lists every gap.
The unknown state is `None`, distinct from the two known reduction outcomes
`CaptureSlot::Empty` and `CaptureSlot::Omitted`. Feeding either of those
outcomes for unknown inputs would silently skip their rows. Neither API
folds a partial tree or returns a digest.

## Anchors and independent checks

All addresses are ELF virtual addresses. The
[writer join](../RE-009-node115-checkpoint-to-root-slots/README.md) checks
the same fields at 0x5480950 and 0x5481900. Capture at 0x4e34ce0 supplies
74 pointers. Job setup at 0x54423c0 groups the first sixteen under slot
zero, `locus`. The wire trailer `aux` supplies no capture. For Exchange
slots 1 through 58 the pointer index is slot + 15. The Rust test checks
the complete sequence against the writer records, including the distinct
outer `msc` at 58.

The [compact fragment](../RE-009-node115-compact-exchange-root-fragment/README.md)
provides independent leaf hashes for ten slots. The test compares 21 retained
leaf digests across absent and present-zero freeze fixtures.
Changing only the byte at +0x42ad (load at 0x548136e) affects only slot 38,
`evm_enabled`. The other existing visitors cover the
[clock at 15](../RE-009-node115-compact-hlp-cancel-time/README.md),
[optional account value at 26](../RE-009-node115-compact-exchange-root-fragment/integration26/README.md)
and [pvs at 27](../RE-009-node115-compact-pvs/README.md).
The linked ABCI tests exercise those three shapes and the sparse reduction.

## Reproduce offline

Run in the repository root. [Selected output](offline.log) records the
static checks and named Rust tests. Rustc and Cargo 1.95.0, Python 3.12.3.
No captured code, external state, network or key material is used.

```sh
set -e
export CARGO_BUILD_JOBS=2 CARGO_NET_OFFLINE=true
export CARGO_TARGET_DIR="$PWD/work/i11359-root/target"
sha256sum artifacts/node/115/hl-node
python3 -B research/work-items/RE-009-node115-checkpoint-to-root-slots/verify.py
for kind in direct limit; do
    packet=research/work-items/RE-009-node115-rmp-exchange-$kind-leaves
    PYTHONPATH="$packet" python3 -B -c 'import verify; verify.native()'
done
python3 -B research/work-items/RE-009-node115-compact-hlp-cancel-time/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test checkpoint_root --test checkpoint_payload_type
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test checkpoint_commit_watermark --test checkpoint_write_bound
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test compact_exchange_fragment --test top_level_root_capture
rustfmt --edition 2024 --check src/hl-node/src/checkpoint_root.rs src/hl-node/tests/checkpoint_root.rs
```

## Limits and next step

This change connects recovered Rust visitors to missing-state diagnostics.
The materialized images are synthetic fixtures. The source and height labels
do not authenticate their contents. No new child layouts, decoding of a
serialized checkpoint, reference root, execution parity, certificate checks,
network synchronization or executable identity are claimed. The original
local root and checkpoint remain available to existing callers. Before a
native comparison, obtain an authorized checkpoint, materialize its actual
fields and check each available subtree against the corresponding retained
reference position. Never infer a legitimate omission from a missing visitor.
