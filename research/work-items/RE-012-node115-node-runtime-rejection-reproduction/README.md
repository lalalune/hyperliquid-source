# RE-012 · two node-runtime rejection packets stop reproducing after one src/net-utils change (issue #3927)

- Component: node-runtime (evidence upkeep). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node is read, never run.
- Status: **finding, no change to src/ or the registry.** No window is registered, moved or withdrawn; no gate changes.

## Observations (offline.log)

1. On this commit both packets fail their own check: [rejection-task](../RE-012-node115-node-runtime-rejection-task/)
   `rebuild.py --objects OUT --check` stops with `StopIteration` (a compiled function it looks for is gone) and
   [rejection-poll](../RE-012-node115-node-runtime-rejection-poll/) with "Fresh compiler functions differ".
   Their probes build `src/net-utils` and `src/bincode-fork` from the live tree.
2. A bisection over the 150 commits since the packets (3e2f23bec8) that touch those two crates finds the first failing
   commit 508345cd81 (transport, #3911, "reconstruct node #115 TCP writer LZ4 dictionary allocation"). It changes only
   `src/net-utils/src/lz4.rs` in those crates; the file has not changed since.
3. On this commit's src/ with only `lz4.rs` replaced by its version before 508345cd81
   ([lz4-before-508345cd81.rs](lz4-before-508345cd81.rs), equal to 7b56eb22394's file), both checks pass with the
   numbers the packets record.
4. On this commit's src/ with only the `#[inline]` attribute on `compress_prepend_size` removed (the rest of
   508345cd81 kept: boxed dictionary, `BlockSink`, `#[inline(never)]` on `compress_block`), both checks pass too.
5. 508345cd81's own packet [RE-012-i3911-b-lz4-dictionary](../RE-012-i3911-b-lz4-dictionary/) registers no window
   (its README: rebuilt poll 4,461 B against 4,348). Its `rebuild.sh` does not build on this commit: cargo cannot
   resolve `serde_json = "=1.0.152"` (required by src/net-utils) against its Cargo.lock (1.0.154). So whether
   observation 4 changes that packet's comparison is not known.

The registered windows whose evidence is these two packets: 23 windows, 9,103 B (rejection-task 21: foundation 6,496,
transport/rust-core 536, node-runtime/rust-core 365, node-runtime/rust-alloc 100; rejection-poll 2: node-runtime 1,202,
foundation/vendored-crates 404). Their committed bodies and records are unchanged and still verify against the node
bytes; only their rebuild from today's src/ fails.

## Inference and open question

- The `#[inline]` on `compress_prepend_size` changes inlining in the shared TCP write code that both probes compile,
  so the rejection bodies change although they do not call the compressor directly. Nothing here says which inline
  choice #115 used; 508345cd81 gives no binary observation for that attribute (its observations are about the
  dictionary allocation, which observation 4 keeps).
- Suggested resolution for the transport lane (owner of src/net-utils): drop that one attribute unless a #115
  observation needs it, then rerun this packet and the lz4-dictionary packet (after its lock is fixed). Until then the
  two rejection packets reproduce only with `check.sh lz4-before` or `check.sh no-inline`.

## Reproduce

    P=research/work-items/RE-012-node115-node-runtime-rejection-reproduction
    for m in main lz4-before no-inline; do bash $P/check.sh $m work/rr; done

Test: `tests/test_node_runtime_rejection_reproduction_115.py` (no build) checks the kept file, the variant script and
the logged results.
