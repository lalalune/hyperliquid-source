# RE-009 #3923: the hash-signature recheck bodies 0x5afa3b0 / 0x5afa5d0

Question: after a staking or validator update, `0x54cae80` (case 3) and `0x54ca6b0` call the
recheck bodies `0x5afa3b0` / `0x5afa5d0` with `(tracker, ctx, stake, &&vset)`. Earlier packets
pin pieces of this path statically (RE-008-digest-quorum-votes-115, RE-017 producer gates,
RE-009-node115-part-abci-06-proof) and execute the prune it ends with
(RE-009-i3923-hash-signature-prune-115), but no packet executes the bodies or their
producers `0x5373e40` / `0x5374b70`. What does a recheck select, schedule, seal and prune,
and do the Rust models agree?

- Component ID: `abci` (task RE-009, issue #3923). Callers' Locations: line 174:42
  (`0x64bc830`, schedule) and 184:22 (`0x64bc848`, prune) of `l1/src/abci/hash_signature_tracker.rs`.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: origin/main `cc5c7fb130`; uses only the merged shared interpreter `tools/x86_115.py`.
- Claim status: everything under "Evidence" is observed by executing the instruction bytes in the
  offline interpreter (the binary is never run), except the stake check (see scope). Names
  ("pending", "stake check", "count gate", "schedule", "seal") are inferences carried over from
  RE-008 / RE-017. Layouts are what the executed code reads and writes, not recovered types.
- Scope included: complete FDEs `[0x5afa3b0,0x5afa5cf)` and `[0x5afa5d0,0x5afa7ef)` (543 B,
  120 instructions each) and **every direct callee executed from the target bytes**: the producers
  `[0x5373e40,0x5374b63)` / `[0x5374b70,0x5375893)` (3,363 B each) with their map walkers
  (`0x4e18e60`, `0x513cef0`), set collectors (`0x53485b0`, `0x5349140`), set drops, map clones
  (`0x583a870`, `0x5856030`), the schedule insert `0x4dbe1e0`, the prunes `0x5376f80` /
  `0x5376540`, the row drop `0x5b18960` and the IntoIter drop `0x59d11c0`. `.got` slots whose
  relocation target is an FDE start (RawVec `grow_one` wrappers and `finish_grow` `0x5963650`) also
  run from the target bytes. Python serves only the allocator slots (`0x64df480` alloc,
  `0x64df4a0` dealloc, `0x64df588` realloc), memcmp / memcpy / memmove, the 20-byte sort, the Once
  slot `0x64df9f0` (counted), panic and alloc-error slots (which stop the run), and **the shared
  stake check `0x36c7f70`** (13 callers; RE-008-digest-quorum-votes-115 publishes its predicate
  `2*total < 3*S`): the Python stub reads the `BTreeSet<[u8;32]>` it is handed and applies that
  formula with per-case weights.
- Scope excluded: the stake check's own body and the staking map it reads at `stake+0x58`;
  candidate signer maps in B-tree form (not built, see unreached sites); landing pads; byte identity;
  the callers `0x54cae80` / `0x54ca6b0`.

## Reproduce

From the repository root, Python 3.12, standard library only (about 4 minutes):

```sh
python3 -B research/work-items/RE-009-i3923-hash-signature-recheck-115/verify.py
(cd research/work-items/RE-009-i3923-hash-signature-recheck-115 && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/node115-abci/Cargo.toml --test recheck_115 --test checkpoint_execution
CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-hash-signature-recheck-115/model_mutants.py
```

`verify.py` regenerates `summary.json`, `cases.tsv` and `mutants.tsv` and exits 0 only if they
equal the committed files, the reconstruction has 0 mismatches, both bodies agree, nothing halts,
both twin pairs are shape-equal and every negative control is caught (`--write` rewrites them).
`verify.log` is its raw output. `model-tests.log` is the raw output of `model_mutants.py`: the
node115-abci tests on the model and on four model mutants (rustc 1.95.0; the script restores the
source file afterwards).

## Evidence

Coordinates are virtual addresses. Signature: `recheck(tracker, ctx, stake, &&vset)`; `ctx+0x10`
is the seal height and `ctx+0x60` the 12-byte time stored in the schedule; `stake` is used only as
the stake check's first argument and its `+0x58` word as the second.

1. **Producer (`0x5373e40` / `0x5374b70`).** Walks the height map at `tracker+0x18` in key order
   and skips every row whose selector byte `+0x20` is 0 (selected). For a pending row it walks the
   candidate map in digest order. For each candidate it collects the 32-byte keys of the map at
   candidate `+0` (0x68-byte rows) into a `BTreeSet<[u8;32]>` (`0x53485b0`; node keys `+0`, stride
   0x20, len u16 `+0x16a`) and calls the stake check. Only if that passes does it collect the
   20-byte keys at candidate `+0x20` (0x60-byte rows) into a set (`0x5349140`) and apply the count
   gate: f64 `tracker+0x38` equal to ±0.0 passes; otherwise it counts the keys of that set found in
   `vset` (a `BTreeSet<[u8;20]>`, words `{root, height, len}`) and passes iff
   `(f64)count > (f64)vset.len * fraction` (`ucomisd`/`seta` at `0x53747cc`). NaN never passes.
   The first passing candidate wins: the row's selector is cleared, its digest written to
   `+0x21..+0x41`, and one 0x68-byte output row `{height, clone of the 32-byte key map, clone of
   the 20-byte key map, digest}` is pushed. The walk then moves to the next height.
2. **Per output row, in order (`0x5afa430..0x5afa541`):** `tracker+0x80 = max(+0x80, height)`
   (unsigned, `cmova`); if the dword at `0x64f01d8` is non-zero the Once slot is called first;
   `0x4dbe1e0(tracker+0x60, height, ctx+0x60, 174:42)` inserts or replaces the schedule row
   (0x18-byte rows `{height, u64, u32}`; a replaced row takes the new time); if `height ==
   ctx+0x10` the u16 at `tracker+0x90` is set to 1 (sealed, and the optional digest at `+0x91`
   becomes None); then the prune runs with `height.saturating_sub(50_000)` and its returned Vec is
   freed; the row's clones are dropped (`0x5b18960`).
3. **The schedule is never pruned.** The cutoff of a later row removes earlier heights from the
   `+0x18` map (including those selected in the same pass), but every `+0x60` row below the cutoff
   survives (193 such rows over the grid).
4. **Twins.** `0x5afa3b0` / `0x5afa5d0` and `0x5373e40` / `0x5374b70` are instruction-for-instruction
   equal except rel32 call/jump targets and rip displacements (18 and 34 instructions; checked
   by `twin_shape`), and the two bodies give identical results in every case.

Results over 381 cases (flat height maps with ring wrap and spare capacity, one- and two-level
B-trees; candidate maps flat and B-tree; 0..20 validators in one- or two-level sets; 32-byte key
sets of 0..8 and 20-byte sets of 0..16 keys; fractions 0.0, -0.0, 0.5, 1.0, 1/3 and NaN; count-gate
edges; watermarks 0..u64::MAX; seal heights on and off the selected rows; pre-scheduled heights
below, at and above the cutoff; Once state 0 and non-zero):

- both bodies equal the reconstruction (`model()` in `verify.py`): **0 mismatches**, 0 copy
  disagreements, 0 halts; 300 selections, 1,579 stake-check calls (inputs and order compared),
  223 pruned heights, 57 schedule replacements, 72 seals.
- 110 of 120 instructions of each body and 573 of 722 of each producer reached.

Controls:
- Negative controls (each wrong reconstruction is rejected by the binary results, cases caught):
  `last_digest_first` 249, `recheck_selected` 162, `no_count_gate` 149, `count_all_short` 72,
  `count_ge` 42, `keep_old_time` 46, `seal_on_watermark` 20, `cutoff_from_watermark` 45,
  `prune_schedule` 76.
- Mutation: each of the 71 conditional jumps of `0x5afa3b0` and `0x5373e40` flipped and run on 181
  sampled cases. 61 are killed and no reached site survives. 10 are unreached: `0x53741eb` /
  `0x53742ed` (signer maps in B-tree form, not built), `0x5374899` / `0x53748a2` / `0x5374961` /
  `0x537496a` (cloning those B-tree forms), and `0x537452d` / `0x5374610` / `0x5374757` /
  `0x5374769` (the eight-way unrolled descent paths of the 20-byte set iterator, which only trees
  of height 8 or more take). `mutants.tsv` lists every site.

## Implementation and comparison

Two Rust models describe this path:

- `node115-digest-vote-admission` `tracker::recheck` already selects the first supported
  candidate per pending height and returns `{height, digest, support}` rows, matching the
  producer's row content and order observed here. Not changed.
- `node115-abci` `HashSignatureTracker::recheck_candidates_with_seal_target` selects the same way
  and then runs `schedule_selection` per row (watermark, schedule insert, seal on equality,
  prune). **Correction:** its `prune_below` also removed `pending_heights` (the `+0x60` schedule)
  below the cutoff. #115 does not (evidence item 3, and the prune packet shows the prune writes only
  `tracker+0x18..+0x38`). `prune_below` now prunes only the height map and its handoff projection;
  `tests/checkpoint_execution.rs` `validator_recheck_uses_promoted_height_for_seal_and_cutoff`
  encoded the old behaviour (9_999 removed at cutoff 10_000) and now expects 9_999 kept.
  New `tests/recheck_115.rs` replays cases 0..31 (two selections, pruning of the selected height 9
  and of 5, schedule {3, 5, 60_010}, watermark, seal on four seal heights) and the count-gate edge
  cases 33..80 (all six fractions, overlaps 0..3, with and without outsiders). Both tests pass on
  the model; `model_mutants.py` shows each of four model mutants (schedule pruned, selected heights
  rechecked, last digest first, seal on watermark) fails at least one of them.

## Results and limitations

- The recheck's observable behaviour is executed and matched for both copies with their producers;
  one model divergence is corrected. No byte windows are added and no progress gate changes
  (`identity` stays false).
- Not established: byte identity; the stake check's body and staking map (served by RE-008's
  formula); candidate signer maps in B-tree form; source type names; what the Once at
  `0x64f01c0` initialises.
- Next question: rebuild `0x5afa3b0` from source with rustc 1.95.0 now that its callee order and
  layouts are pinned, or execute the callers `0x54cae80` case 3 / `0x54ca6b0` to bind `ctx` and
  `stake` to the exchange state.
