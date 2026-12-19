# RE-009 #3923: the hash-signature threshold setters 0x54cf1b0 / 0x54cf3c0 and their dispatchers

Question: the recheck bodies `0x5afa3b0` / `0x5afa5d0` (RE-009-i3923-hash-signature-recheck-115)
take `(tracker, ctx, stake, &&vset)`, but no packet ties those arguments or the count-gate
fraction at `tracker+0x38` to target code that writes them. Who calls the recheck, with which
pieces of the state, and where does the fraction come from?

- Component ID: `abci` (task RE-009, issue #3923). The recheck path ends in
  `l1/src/abci/hash_signature_tracker.rs` (Locations 174:42 / 184:22, see the recheck packet).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: origin/main `5de5e7f0fb`; uses the merged shared interpreter `tools/x86_115.py`
  and imports the merged recheck packet's `verify.py` (SHA-256
  `e06c047b6d5878a33568878b71f85405f31629d9bdfe2a699babfdf15ae78f93`, checked at import) for its
  fixtures, model and 381 cases.
- Claim status: everything under "Evidence" is observed by executing the instruction bytes in the
  offline interpreter (the binary is never run). Names ("setter", "dispatcher", "count fraction",
  "second value") are inferences. The state type `S` and the objects behind selectors 0 and 1 are
  not identified.
- Scope included: complete FDEs of the setters `[0x54cf1b0,0x54cf3bd)` / `[0x54cf3c0,0x54cf5cd)`
  (525 B, 124 instructions each), the dispatchers `[0x54cae80,0x54cb646)` / `[0x54ca6b0,0x54cae76)`
  (1,990 B, 396 instructions each; only their prologue, the selector jump and the selector 1
  early return are claimed), the recheck bodies and everything they call (as in the recheck
  packet, including its Python stake check served with RE-008's formula), the collector
  `0x5b97860` the setters call for selector 1, and the caller snippets `0x538d337..0x538d3a2`
  (in `0x538cd30`, 44,573 B) and `0x5398157..0x53981c2` (in `0x5397b50`).
- Scope excluded: dispatcher cases 0 and 1 beyond their first callee (`0x36879a0`,
  `0x5b94490` / `0x5b8b5a0`); the selector-1 map in B-tree form; the rest of the two 44 KB
  callers, including the parse through the `.got` slot `0x64e6af0` that produces the second value;
  byte identity; what the second value at `tracker+0x40` controls.

## Reproduce

From the repository root, Python 3.12, standard library only (about 3 minutes):

```sh
python3 -B research/work-items/RE-009-i3923-hash-signature-threshold-dispatch-115/verify.py
(cd research/work-items/RE-009-i3923-hash-signature-threshold-dispatch-115 && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/node115-abci/Cargo.toml --test threshold_dispatch_115 --test recheck_115 --test checkpoint_execution
CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-hash-signature-threshold-dispatch-115/model_mutants.py
```

`verify.py` regenerates `summary.json`, `cases.tsv`, `bounded.json`, `clamp.tsv` and `mutants.tsv`
and exits 0 only if they equal the committed files, every full run matches the model, every
bounded and clamp run matches its expectation, every negative control is caught and no reached
mutant survives (`--write` rewrites them). `verify.log` is its raw output. `model-tests.log` is the
raw output of `model_mutants.py` (rustc 1.95.0; the script restores the source file afterwards).

## Evidence

Coordinates are virtual addresses; offsets are relative to the first argument `S`.

1. **Two callers, two layouts.** The only direct calls of the setters are `0x538d39d` (in
   `0x538cd30`, calls `0x54cf1b0`) and `0x53981bd` (in `0x5397b50`, calls `0x54cf3c0`). The
   dispatchers are called by the setters (`0x54cf27f`, `0x54cf48f`) and, from the same two
   functions, with selectors 0, 1, 2, 3 in order after `0x53d8030` (`0x539200b..0x5392032`,
   `0x539ce2b..0x539ce52`). Each setter/dispatcher pair is one shape over a different `S` layout:
   `twin_diff` finds the same instruction count with only rel32 targets, rip displacements and
   other operands (the `S` offsets) differing (setters 2 / 6 / 11 instructions, dispatchers
   15 / 11 / 15).

2. **Selector tables.** Setter tables `0x926b0c` / `0x926b1c` and dispatcher tables `0x926a70` /
   `0x926a44` hold 4 entries each (selector is a u8, `movzbl`). Executed per selector:

   | selector | setter writes `(xmm0, xmm1)` at (B = `0x54cf1b0`, A = `0x54cf3c0`) | dispatcher then calls |
   | --- | --- | --- |
   | 0 | `S+0xbf0` / `S+0x1760` | `0x36879a0(out, S+0xbb8 / S+0x1728, S+0x3f08 / S+0x4a78, &(S+0xdb8 / S+0x1928))` |
   | 1 | `S+0x4088` / `S+0x4bf8` and `+0xe8` of every 0x130-byte row of the flat map at `S+0x4058` / `S+0x4bc8` | nothing if byte `S+0x4098` / `S+0x4c08` is 0; otherwise `0x5b94490` / `0x5b8b5a0` |
   | 2 | `S+0x3dd0` / `S+0x4940` (= tracker `S+0x3d98` / `S+0x4908` `+0x38`) | `0x5afa5d0(S+0x3d98 / S+0x4908, S, S+0x3f08 / S+0x4a78, &(S+0xdb8 / S+0x1928))` |
   | 3 | `S+0x3e88` / `S+0x49f8` (= tracker `S+0x3e50` / `S+0x49c0` `+0x38`) | `0x5afa3b0(S+0x3e50 / S+0x49c0, S, S+0x3f08 / S+0x4a78, &(S+0xdb8 / S+0x1928))` |

   So each layout holds **two** hash-signature trackers, rechecked by different body copies.
   `ctx` is `S` itself (seal height `S+0x10`, time `S+0x60` u64 / `S+0x68` u32); `stake` is
   `S+0x3f08` / `S+0x4a78` (the stake check key is its `+0x58` word); the 20-byte validator set
   is the `BTreeSet` stored at `S+0xdb8` / `S+0x1928`. The same `stake` and set go to selector 0.
   The pair is stored bit for bit (NaN, -0.0, subnormals); xmm0 goes to `+0x38`, xmm1 to `+0x40`.
   For selector 1 the setter collects one pointer per target (`0x5b97860`), writes them and frees
   the Vec; the flat map form is `{cap, ptr, head, len}` with ring wrap, and a first word of
   `1<<63` selects a B-tree form (not built here).

3. **Selectors 2 / 3 end to end.** Setting the pair and running the dispatcher equals
   "store the pair, then recheck that tracker with the new count fraction": every selected
   height, prune, schedule row, watermark and seal matches the recheck packet's model evaluated
   with the new fraction, and the run writes nothing in `S` outside that tracker's `+0x18..+0x48`,
   `+0x60..+0x88` and `+0x90..+0xb2`.

4. **Caller clamp.** Before the setter call the caller computes, from `xmm3` and `xmm1`:
   `+0x38` = 1.0 if `xmm3` is not finite (`abs bits > 0x7fefffffffffffff`, `jg` at `0x538d362`),
   else `minsd(0.7, maxsd(0.0, xmm3))` (constants `0x4592b0` = 1.0, `0x459a10` = 0.7), which keeps
   -0.0 as -0.0; `+0x40` = `xmm1` if finite (`jl` at `0x538d392`), else 1.0. The selector is the
   byte at `rsp+0x18`, `S` the word at `rsp+0x10`. Both copies agree.

Results:

- Full runs (selectors 2 and 3 of both setters over the recheck packet's 381 cases, the case's
  fraction as the new value and a different stale value in the tracker): **1,524 runs, 0
  mismatches, 0 halts**; 1,200 selections, 6,316 stake-check calls, 288 seals.
- Bounded runs (selectors 0 and 1; maps of 0, 1, 2, 3, 5 rows, flat, wrapped and with spare
  capacity; flag 0 and 1; two pairs): 124 runs, 0 failures.
- Caller clamp: 308 runs (14 `xmm3` x 11 `xmm1` values x 2 sites), 0 failures.

Controls:
- Negative controls (wrong reconstructions rejected by the executed results, runs caught):
  `read_stale_fraction` 768 (recheck using the tracker's old `+0x38`), `swap_trackers` 1,524,
  `pair_order_swapped` 1,292; clamp `nonfinite_to_cap` 66, `no_upper_cap` 88,
  `negative_zero_to_zero` 22, `second_not_defaulted` 84.
- Mutation: each of the 20 conditional jumps of the two setters flipped and run on 40 full and
  4 bounded runs: 18 killed, no reached site survives. The 2 unreached sites (`0x54cf2b8`,
  `0x54cf4c8`) are in the B-tree branch of the selector-1 map.

## Implementation and comparison

`node115-abci` `HashSignatureTracker` now has `count_fraction` (`+0x38`) and `second_fraction`
(`+0x40`) and `set_fractions_and_recheck`, which stores both and runs
`recheck_candidates_with_seal_target` with the stored fraction in place of
`support.fraction_20`. `clamp_quorum_fractions` models the caller clamp bit for bit. Existing
methods are unchanged (`record_vote` still takes the fraction from `SupportContext`; whether the
record path reads `+0x38` is not examined here). New `tests/threshold_dispatch_115.rs` replays
eight count-gate cases (38, 42, 52, 54, 64, 68, 70, 80; the stale value would give a different
result) and 12 clamp rows. `model_mutants.py`: each of four model mutants (recheck with the stale
fraction, -0.0 floored to 0.0, non-finite fraction to 0.7, second value not defaulted) fails a test.

## Results and limitations

- Who calls the recheck, with which arguments, and how the count fraction reaches `tracker+0x38`
  is executed and matched for both layouts. No byte windows are added and no progress gate
  changes (`identity` stays false).
- Not established: what `S` is (two layouts of one state shape, called from two 44 KB functions),
  which action or input feeds `xmm3` / the parsed second value, what selectors 0 and 1 drive
  past their first callee, the B-tree form of the selector-1 map, and what `+0x40` controls.
- Next question: execute dispatcher case 0 (`0x36879a0` with the selector-0 object and the same
  stake and validator set, one of the 13 stake-check callers) against a model, or identify the
  action in `0x538cd30` that reaches `0x538d337`.
