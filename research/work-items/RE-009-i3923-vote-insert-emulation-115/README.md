# RE-009 #3923: the vote insert bodies 0x28aeac0 / 0x28b2f10

Question: `0x27606d0` / `0x2760bc0` (record a digest vote) hand each accepted vote to `0x28aeac0` /
`0x28b2f10`. RE-009-i3923-tracker-record-vote-emulation-115 stubs both, and
RE-017-node115-digest-vote-admission decodes their admission rule statically only. What do the two
bodies store, replace, select and return when executed, and do the Rust models agree?

- Component ID: `abci` (task RE-009, issue #3923).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `x86_115.load_image`).
- Source commit: origin/main `818f520aaf`; uses the merged interpreter `tools/x86_115.py` and the
  fixtures of RE-009-i3923-hash-signature-recheck-115 (imported with a SHA-256 check).
- Claim status: "Evidence" is observed by executing the instruction bytes in the offline interpreter
  (the binary is never run), except the two served predicates below. Names ("selected", "supported",
  "signature") are inferences carried over from RE-008 / RE-017. Layouts are what the code reads and
  writes, not recovered types.
- Scope included: complete FDEs `[0x28aeac0,0x28b02a9)` and `[0x28b2f10,0x28b46f9)` (6,121 B, 1,276
  instructions each) with every callee run from the target bytes, among them the map searches, tree
  walkers, entry / or_default pairs, the support test `0x28a9db0`, both signature inserts
  (`0x2dc0820`, `0x2dc0df0`), the map clones and drops. `summary.json` lists all of them with
  instructions reached.
- Served by Python: the stake check `0x36c7f70` (RE-008's published `2*total < 3*S`); the 32-byte
  key test `0x37141b0`, reached through GOT slot `0x64e6ac0` (a per-case set; its argument is
  checked); allocator, memcmp, memcpy and panic slots.
- Scope excluded: the bodies of those two predicates, landing pads, the callers, byte identity.

## Reproduce

From the repository root, Python 3.12, standard library only (12 to 17 minutes):

```sh
python3 -B research/work-items/RE-009-i3923-vote-insert-emulation-115/verify.py
(cd research/work-items/RE-009-i3923-vote-insert-emulation-115 && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target python3 -B research/work-items/RE-009-i3923-vote-insert-emulation-115/model_mutants.py
```

`verify.py` regenerates `summary.json`, `vectors.tsv`, `bound.tsv` and `mutants.tsv` and exits 0 only
if they equal the committed files, the reconstruction has 0 mismatches, both bodies agree, nothing
halts, the bodies are shape-equal and every negative control is caught (`--write` rewrites them,
`--quick` skips the mutants). `verify.log` and `model-tests.log` are raw outputs.

## Evidence

Signature: `insert(out, tracker, height, &digest, &pair, &signature, stake, &&vset)`. `pair` is 54
bytes: tag and 32-byte key at `+0`, tag and 20-byte address at `+0x21`. The height map is at
`tracker+0x18`; no other tracker byte and no input changes.

1. **Order.** The key is handled first, then the address. A key must pass `0x37141b0(stake, &key)`;
   an address must be in `**vset`. A signer that fails is skipped and the other is still handled.
2. **Admission** (confirms RE-017 by execution). A height selected for another digest skips the
   signer. If the digest is already a candidate at the height, the signer is admitted without a
   count. Otherwise the open (not selected) candidates of all heights whose map *of the same
   family* holds the signer are counted, and more than 2,199 skips it. The key vote may create the
   candidate, so the address of the same vote then bypasses the count.
3. **Store.** The 72-byte signature is inserted in the family's map; a repeated vote replaces the
   earlier signature, also at a height already selected for this digest.
4. **Selection.** The support test runs before and after the insert, but only while the height is
   unselected. On the change from unsupported to supported the height's digest is set and `out` receives
   clones of both signer maps and the digest. It is edge-triggered: a vote on a candidate that is
   supported but unselected selects nothing. When the key selects, the clone lacks the address of the
   same vote, although the address is stored.
5. **Tail.** With more than 1,100 heights the body collects *references* to the first ten height
   keys and frees the vector unused.
6. **Twins.** The bodies are equal instruction for instruction except 29 rel32 targets and 19 rip
   displacements, and give identical results in every case.

Results over 568 cases (flat maps with ring wrap and spare capacity, one- and two-level B-trees
for heights, candidates and signers, map sizes around the 32 and 64 row form changes, all six fractions of
the recheck packet, counts 2,199 / 2,200 / 2,201): 0 mismatches against the reconstruction (`model()`
in `verify.py`), 0 copy disagreements, 0 halts; 34 votes select, 382 store without selecting, 152 change
nothing. 1188 of 1276 instructions of each body are reached.

Controls:
- Negative controls, cases caught by the binary results: `address_first` 158, `address_unchecked` 130, `collect_early` 4, `existing_counted` 17, `families_merged` 2, `keep_old_signature` 89, `level_triggered` 93, `limit_minus_one` 12, `limit_plus_one` 25, `selected_conflict_admitted` 53, `selected_counted` 10.
- Mutation: each conditional jump of `0x28aeac0` flipped, each mutant run until a case rejects it.
  122 of 129 are rejected. The six survivors that are reached (`0x28afb2f` .. `0x28afbf6`) all lie
  in a candidate lookup `[0x28afb2a,0x28afc12)` just before the insert, whose result is not used, so
  flipping them changes nothing observable; `0x28b028c` is a landing pad.

A first fixture put the parent word of the 32-byte-key node at `+0`; the target has keys `+0`, parent
`+0x160`, values `+0x168`. Only cases that vote on a stored tree-form candidate notice, so the
generated grid now favours those.

## Implementation and comparison

No model change was needed.

- `src/node115-abci/tests/vote_insert_115.rs` replays `vectors.tsv` against
  `HashSignatureTracker::record_vote` (height map after the vote, selection) and `bound.tsv` for the
  2,200 bound and the key-first order. That model keeps signer ids, not signatures, so signatures are not compared there.
  `vectors.tsv` holds the 388 cases with at most 12 heights and 60 candidates whose total stake is the
  sum of the weights, which is how that model derives it; 18 of the 34 selecting cases are among them.
- `src/action-dispatch/src/digest_vote.rs`
  `repeated_vote_replaces_signatures_like_the_115_insert_body` checks evidence item 3 on the model that
  does keep signatures (hand-written cases, not a vector replay).
- `model_mutants.py`: each of six model mutants fails its test.

## Results and limitations

- The insert that the record-vote packet stubs is executed and matched for both copies. No byte
  windows are added and no progress gate changes.
- **Byte identity was attempted and not reached.** The best rustc 1.95.0 candidates had 5,899 to 6,291 B
  against 6,121 B and at most 0.84 similarity. The open difference is the signer's stack slot, which the
  target splits 20 / 12 bytes; no tried source shape reproduces it.
- Not established: the bodies of `0x36c7f70` and `0x37141b0`, source type names, what the ten
  collected heights were for (perhaps a log statement).
- Next question: run `0x27606d0` with this insert in place of its stub.
