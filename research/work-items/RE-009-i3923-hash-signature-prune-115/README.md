# RE-009 #3923: the hash-signature prune bodies 0x5376540 / 0x5376f80 / 0x28ac490 / 0x28aced0

Question: the record bodies `0x5afa7f0` / `0x5afadd0`, the outlined steps `0x27605d0` /
`0x27604d0` and the inserts `0x5afa5d0` / `0x5afa3b0` all end by calling a prune with
`height.saturating_sub(50_000)`. `RE-008-digest-quorum-entry-builder-115`,
`RE-001-node115-tracker-watermark-cutoff` and `RE-009-i3923-hash-signature-record-inline-115`
leave its body unmapped. What does it remove, what does it return, and does the Rust model's
`split_off` in `src/action-dispatch/src/digest_vote.rs` agree?

- Component ID: `abci` (task RE-009, issue #3923). Source Location of the callers:
  `l1/src/abci/hash_signature_tracker.rs` line 184:22.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: origin/main `01e010d4c2`; uses only the merged shared interpreter `tools/x86_115.py`.
- Claim status: return values, stores, frees and the support count below are observations from
  executing the instruction bytes in the offline interpreter (the binary is never run). Names
  ("height map", "candidate", "signer rows", "selected", "support") are inferences carried over from
  RE-017 / RE-008. Layouts are what the executed code reads and writes, not recovered types.
- Scope included: complete FDEs `[0x5376540,0x5376f7b)`, `[0x5376f80,0x53779bb)`,
  `[0x28ac490,0x28acecb)`, `[0x28aced0,0x28ad90b)` (2,619 B, 541 instructions each), with **every
  direct callee executed from the target bytes** (split `0x4de4560` / `0x4de55d0` and the B-tree,
  flat-map, set-collect, filter and drop helpers they reach). Only GOT slots are served by Python:
  allocator `0x64df480`/`0x64df4a0`, `grow_one` `0x64e6ab0`, memcmp `0x64dfb50`, memcpy/memmove
  `0x64df508`/`0x64df568`, the 20-byte sort `0x64e4e08`, and panic / alloc-error slots (which
  stop the run if reached). Scope excluded: landing pads, byte identity, the meaning of the fifth
  argument (always 0 from every caller; the body never reads `r8`) and the 184:22 Location
  (never read by the body).

## Reproduce

From the repository root, Python 3.12, standard library only (about 2.5 minutes):

```sh
python3 -B research/work-items/RE-009-i3923-hash-signature-prune-115/verify.py
(cd research/work-items/RE-009-i3923-hash-signature-prune-115 && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/action-dispatch/Cargo.toml --lib digest_vote
CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-hash-signature-prune-115/model_mutants.py
```

`verify.py` regenerates `summary.json`, `cases.tsv` and `mutants.tsv` and exits 0 only if they
equal the committed files, the model has 0 mismatches, the four copies agree, nothing halts, the
support count matches and every negative control is caught (`--write` rewrites them).
`verify.log` is its raw output; `model-tests.log` is the raw output of `model_mutants.py`: the Rust test on the model and on
three model mutants (rustc 1.95.0; the script restores the source file afterwards).

## Evidence

Coordinates are virtual addresses. Call sites (rel32 scan of `.text`): `0x5376540` from
`0x5afa72f` (in `0x5afa5d0`) and `0x5afacce` (in `0x5afa7f0`); `0x5376f80` from `0x5afa50f`
(`0x5afa3b0`) and `0x5afb2ae` (`0x5afadd0`); `0x28ac490` from `0x2760661` (`0x27605d0`);
`0x28aced0` from `0x2760561` (`0x27604d0`).

Signature: `prune(out: &mut Vec<u64>, tracker, cutoff: u64, &&vset, 0, &Location)`.

1. **Split.** `0x5376580` calls the split `0x4de4560(tmp, tracker+0x18, &cutoff)`; the result
   (entries `>= cutoff`) is written to `tracker+0x18..+0x38` and the old words (entries
   `< cutoff`) are consumed. The height map is an L1Map: words `{cap, ptr, head, len}` of a
   ring buffer of 0x50-byte rows `(u64 height, 0x48-byte value)`, or, when `cap` is
   `0x8000000000000000`, `{_, root, height, len}` of a B-tree (keys `+8`, values `+0x60`
   stride 0x48, `len` u16 `+0x37a`, edges `+0x380`). The split turns a B-tree part of at most 31
   entries into the flat form (`cmp rax, 0x1f` at `0x4de46e1`): over the 151 B-tree cases the
   kept part is a B-tree exactly when it has more than 31 entries (14 cases), flat otherwise.
2. **Returned Vec.** The removed heights, in key order, with capacity equal to their number
   (`out = {cap, ptr, len}` at `0x5376e4e`). All callers free it unread.
3. **Drops.** Each removed row's value (candidate map at `+0`, selector byte `+0x20`, digest
   `+0x21`) is dropped with all nested allocations (`0x585c6e0`, B-tree form via `0x52505f0`);
   kept rows are moved bit-for-bit and none of their allocations is freed; the old storage is
   freed or reused by the new map; the validator set is only borrowed.
4. **Nothing else is written.** Tracker bytes outside `+0x18..+0x38` are equal before and after
   in every case, so the `+0x60` schedule, watermark `+0x80` and boundary `+0x90..+0xb2` are
   untouched. Selected rows (selector `+0x20` = 0, as in RE-017) are removed like pending ones.
5. **A support count whose result is discarded.** For a removed **selected** row, if the f64 at
   `tracker+0x40` is non-zero and the validator set is non-empty, the body looks up the
   candidate of the selected digest (`0x57f93d0` flat / inline B-tree search with 32-byte memcmp),
   collects its signer rows at candidate `+0x20` (0x60-byte rows, 20-byte address at `+0`) into a
   `BTreeSet` (`0x5349140`), counts the validators **not** in that set (`0x5b75fb0`), and at
   `0x5376d4b` compares `fraction >= 1.0 - missing/len` (`1.0` at `0x4592b0`). Both outcomes only
   free the temporary vector (`0x5376d5f`..`0x5376d97`). 624 such comparisons were observed; the
   count equals `|vset \ signers|` in all of them, while the intersection reading is rejected in
   165 cases. Inference: this is a check whose consumer (probably a log) was compiled out.

Results over 453 cases (flat with and without ring wrap and spare capacity, one- and two-level
B-trees up to 76 rows, cutoffs at 0, 1, u64::MAX, and each height -1/0/+1 (selected heights only for the 76-row shape); selected and pending
rows, candidate maps in both forms, digests present and absent, fraction 0/0.5/1, 0..3
validators):

- `0x5376540` equals the model "keep `h >= cutoff`, return the others in key order" with all
  allocation checks: **0 mismatches**; the four copies give identical results in all 453 cases.
- 433 of 541 instructions of `0x5376540` reached.

Controls:
- Negative controls (each wrong reconstruction is rejected by the binary results): inclusive
  cutoff (147 cases), keep low part (441), selected rows survive (315), cutoff minus another
  50,000 (366), reversed return order (339), intersection count (165).
- Mutation: each of the 43 conditional jumps of `0x5376540` flipped and run on 91 sampled cases.
  23 are killed. 14 reached sites survive, and `verify.py` checks that all of them lie inside the
  selected-row lookup and count block `[0x5376873,0x5376da2)`: flipping them changes only whether
  and how the discarded count is computed, which is further evidence that it reaches no output.
  6 are unreached: `0x5376a7a` (signer map in B-tree form, not built), `0x5376dbb` / `0x5376de5`
  (early exit of the flat drain, not taken on normal return) and three landing-pad sites.

## Implementation and comparison

`src/action-dispatch/src/digest_vote.rs` already prunes with
`self.heights = self.heights.split_off(&cutoff)` and prunes its separate `signatures` map at the
same cutoff (in #115 the signer rows live inside the candidate values of the height rows, so they
go with the row). This packet adds `prune_matches_115_prune_bodies`: cutoff 2 removes a pending
height 0 and a **selected** height 1 with their signatures, keeps height 2, and leaves height 1 in
`selected_at`. The test passes on the model and fails on each of three model mutants (inclusive
cutoff, selected rows survive, schedule pruned too); see `model-tests.log`. No model code changed.
The discarded support count is not modelled because it has no observable effect.

## Results and limitations

- The prune's observable behaviour is now executed and matched for all four copies; no byte
  windows are added and no progress gate changes (`identity` stays false).
- Not established: byte identity, the source type names, what the compiled-out consumer of the
  support comparison was, the fifth argument, and B-tree signer maps (`0x5376a7a`).
- Next question: rebuild the prune from source with rustc 1.95.0 now that its layouts and
  callee order are pinned, or execute the inserts `0x5afa5d0` / `0x5afa3b0` that also call it.
