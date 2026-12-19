# RE-009 #3923: the vote-round quorum scan 0x36879a0 (threshold dispatcher case 0)

Question: for selector 0 the threshold dispatchers call
`0x36879a0(out, S+0xbb8 / S+0x1728, S+0x3f08 / S+0x4a78, &(S+0xdb8 / S+0x1928))`
(RE-009-i3923-hash-signature-threshold-dispatch-115). That packet bounded the call. What does
`0x36879a0` compute, and what does it write?

- Component ID: `abci` (task RE-009, issue #3923). The function is the selector-0 arm of the
  quorum-threshold dispatchers. It uses the same stake check and the same count gate as the
  hash-signature tracker. Its owner is not proved: the ownership tables give it as an open
  lead (`l1-shared` / bridge / exchange), and no byte window is added here.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: origin/main `66a9542745` (written on `eb0c057503`; verify.py output identical on both). The packet uses the merged shared interpreter
  `tools/x86_115.py`. It imports the merged recheck packet's `verify.py` (SHA-256
  `e06c047b6d5878a33568878b71f85405f31629d9bdfe2a699babfdf15ae78f93`, checked at import) for its
  allocator, memcmp/memcpy and panic slots, its stake-check stub, its key/address/digest
  fixtures and its validator-set writer.
- Claim status: everything under "Evidence" was observed by executing the instruction bytes
  in the offline interpreter. The binary is never run. The names "round", "pending",
  "decided", "signer set" and "voter set" are inferences. What the rounds are (their 0x40-byte
  key and the object at `S+0xbb8`) is not identified.
- Scope included: the complete FDE `[0x36879a0,0x368851f)` (2,943 B, 634 instructions) and
  every callee it reaches, all executed from target bytes. These are the round iterator
  `0x4506100`, the candidate iterator `0x37ccf90`, the set collectors `0x451d640` / `0x451f3b0`,
  the set iterator `0x37c5980`, the drops `0x392ffe0` / `0x39094e0`, and the clones `0x391e790`,
  `0x4586260`, `0x391c6a0` and `0x4587ab0`. The one exception is the shared stake check
  `0x36c7f70` (13 callers, RE-008-digest-quorum-votes-115). As in the recheck packet, Python
  serves it with RE-008's `2*total < 3*S` over the 32-byte key set it receives. The three
  call sites are decoded statically.
- Scope excluded: what the dispatchers do with the result (`0x3d5e200` maps the rows, then each
  row goes to `0x54ee070`), the unwind paths, byte identity and the stake check itself.

## Reproduce

From the repository root, with Python 3.12 and only the standard library (about 1 minute):

```sh
python3 -B research/work-items/RE-009-i3923-vote-round-quorum-scan-115/verify.py
(cd research/work-items/RE-009-i3923-vote-round-quorum-scan-115 && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target cargo test --offline --manifest-path src/node115-abci/Cargo.toml --test vote_round_scan_115
CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-vote-round-quorum-scan-115/model_mutants.py
```

`verify.py` regenerates `summary.json`, `cases.tsv`, `vectors.tsv` and `mutants.tsv`. It exits
0 only when four conditions hold: the regenerated files equal the committed ones, every run
matches the model, every negative control catches at least one case, and no reached mutant
survives. `--write` rewrites the files. `verify.log` holds its raw output. `model-tests.log` is
the raw output of `model_mutants.py` (rustc 1.95.0). That script restores the source file
when it finishes.

## Evidence

Offsets are relative to the second argument `O` (`S+0xbb8` / `S+0x1728`).

1. **Callers.** The function has three direct calls. Each one sits right after a dispatcher's
   selector jump (`ffe0`), and each passes `rsi = S+0xbb8 | 0x1728`, `rdx = S+0x3f08 | 0x4a78`,
   `rdi = rsp+0x138` and `rcx = rsp+8`:
   `0x54caee2` (in `0x54cae80`: `488db5b80b0000`, `488d95083f0000`),
   `0x54ca712` (in `0x54ca6b0`: `488db528170000`, `488d95784a0000`), and
   `0x2beed32` (in `0x2beecd0`, a third dispatcher over the `0xbb8` layout: `lea 0xdb8(%rdi)` at
   `0x2beecf4` is stored at `rsp+8`, and its selector table is `0x60a4f4`).
2. **Inputs.** The round map is at `O+0x18`. Its flat form is `{cap, ptr, head, len}` with
   `0x88`-byte rows (key `0x40` B, value `0x48` B). A first word of `1<<63` selects the B-tree
   form `{root, height, len}`. That node has keys at `+0` (stride `0x40`), values at `+0x2c8`
   (stride `0x48`), parent at `+0x2c0`, index at `+0x5e0`, len at `+0x5e2` and edges at `+0x5e8`
   (`0x4506100`). The f64 fraction is at `O+0x38`, the field the setters write
   (`S+0xbf0` / `S+0x1760`). The stake key is `stake+0x58`, read once. The validator set is
   `BTreeSet<[u8;20]>`, with its length word at `+0x10`.
3. **Round value.** A non-zero byte `+0` marks a pending round. The candidates are at `+0x28`
   in the recheck packet's form (`L1Map<[u8;32], 0x40-byte candidate>`). In each candidate the
   32-byte signer set is at `+0` (flat rows `0x20`) and the 20-byte voter set is at `+0x20`
   (flat rows `0x14`). Both sets are `L1Set` maps that can be flat or B-tree.
4. **Rule.** The function visits the rounds in key order and skips any round whose byte `+0`
   is 0. For each pending round it tests the candidates in digest order. Each test collects
   the signer set (`0x451d640`), calls `0x36c7f70(stake, [stake+0x58], &signers)` and then
   collects the voter set (`0x451f3b0`). The count gate passes when the fraction equals zero
   (`ucomisd` at `0x3687f11`, `jne`/`jp` at `0x3687f24`, so both +0.0 and -0.0 pass). Otherwise
   it passes when `(count as f64) > fraction * (vset.len as f64)` (`seta` at `0x36881b1`), where
   `count` is the number of voters in the validator set (20-byte `memcmp` B-tree search). NaN
   fails. The `u64` to `f64` conversions use the exact `unpcklps`/`subpd` sequence, and the count
   has an overflow check (`accum.rs:204`, Location `0x64841f0`). The first candidate that passes
   decides the round, and the function moves on to the next round.
5. **Writes.** For a decided round the function writes the word 0 at value `+0` and the digest
   at value `+8..+0x28` (`0x3688223..0x3688239`). It pushes a `0xa0`-byte row with the round key
   at `+0`, a clone of the signer set at `+0x40`, a clone of the voter set at `+0x60` and the
   digest at `+0x80`. Each clone keeps the source's form (flat through
   `0x4586260` / `0x4587ab0`, B-tree through `0x391e790` / `0x391c6a0`). The result is
   `Vec {cap, ptr, len}` at `out`. Nothing else in the inputs changes. Rounds that are already
   decided, and pending rounds where no candidate passes, are left unchanged.

Results (`summary.json`):

- 460 cases, **0 mismatches against the model and 0 halts**. The cases cover 1,146 rounds
  (941 pending), 2,083 candidates, 1,540 stake-check calls and 215 decisions (83 with a zero
  fraction), and the decisions include 75 B-tree clones. Every case also passes these checks:
  the stake-check call order and arguments, the round-value writes, the inputs left unchanged
  outside those writes, the borrowed inputs left live, the live allocations being exactly the
  result Vec plus its clones, and no deallocation of a wrong size.
- The cases include the outer and candidate maps in flat form (wrapped and with spare
  capacity), in one-leaf B-tree form and in two-level B-tree form. They also include sets in
  both forms, 12 fraction values (±0, 1/3, 1/2, 2/3, 1, 0.25, NaN, ±inf, -0.5, 5e-324), an
  empty validator set, exactly two-thirds stake and count equal to `fraction * len`.
- 584 of the 634 instructions are reached. The unreached instructions are the panic and
  unwind paths.

Controls:

- Negative controls are wrong models rejected by the executed results. The number after
  each is the count of cases that catch it: `rounds_not_marked` 164,
  `closed_rounds_scanned` 128, `count_all_voters` 89, `total_from_voters` 38,
  `zero_not_bypassed` 32, `count_ge` 55, `all_supported` 117, `last_supported` 117.
- Mutation: each of the 48 conditional jumps of `0x36879a0` was flipped and run on a sample of
  74 cases. **48 of 48 were killed**, and every site is reached.

## Implementation and comparison

The new module `node115-abci` `vote_rounds::decide_pending_rounds(rounds, weights, fraction,
validators)` operates on `BTreeMap<K, HeightEntry<Candidate>>`. In that map `selected == None`
is a pending round. The function reuses `digest_support_gate::supports`, with the total taken
from `validators.len()`, and it sets `selected = Some(digest)` on the rounds it decides.
`tests/vote_round_scan_115.rs` replays all 460 rows of `vectors.tsv` (inputs plus the
**executed** #115 result). It rebuilds the fixture bytes so that the Rust map orders equal the
target's, and it checks the decided rounds and the unchanged ones. A second test checks the
zero-fraction bypass for both signs and the failure with NaN. `model_mutants.py` builds five
model mutants and each fails a test: decided rounds rescanned, total + 1, last passing
candidate, round not marked, and zero fraction not bypassed.

## Results and limitations

- Established: the semantics of dispatcher case 0 through its first callee. A
  threshold-setter change on selector 0 re-runs this scan with the new fraction. That
  completes the executed coverage of selectors 0, 2 and 3. Selector 1 is still bounded to its
  first callee.
- No byte windows are added and no progress gate changes (`identity` stays false).
- Not established: what the rounds are (the 0x40-byte key, whose byte `+0x38` the consumer
  treats as a tag with 6 as the end marker, and the object at `S+0xbb8`), what
  `0x3d5e200` / `0x54ee070` do with the decisions, and the selector-1 path (`0x5b94490` /
  `0x5b8b5a0`).
- Next question: execute `0x54ee070` on one decision row to identify the round type, or
  execute selector 1 (`0x5b94490` with the `S+0x4058` map).
