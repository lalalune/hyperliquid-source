# RE-015 #3921: what node #115 answers for tokenConciseAnnotations

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `c06caa336b` plus
  `RE-015-i3921-token-annotation-115` (same branch), whose state model, machine and served
  functions this packet imports. No reference source for the node code.
- Claim status: observation for the reader results and the reply status and body bytes
  (interpreted from #115 by `replay.py`); observation for the info-api comparison. The token
  index and rows are a model (see limits).
- Scope included: request 47 (`tokenConciseAnnotations`): the reader `0x2cfa3f0` (FDE
  `0x2cfa3f0..0x2cfa624`, called by the request closure `0x2a5b250` at `0x2a5b352` and
  `0x2a5b470` with `[state+0xb00]`), run with everything it reaches: the collector `0x2381930`,
  the iterator `0x294cb00` (token class `0x3c07600`, concise copy `0x2f05140` via GOT
  `0x64e4dd8`), the small and large sorts, the reduction `0x231a970`, the VecDeque builder
  `0x24d64b0` and the BTreeMap builder `0x23b1980`; then the reply selector `0x2f00c30` with
  reply tag 0x31 (service `0x29748cd`). info-api: no source change beyond the `hidden_tokens`
  skip of `RE-015-i3921-token-annotation-115`; a new test.
- Scope excluded: the closure `0x2a5b250` itself (its timing matches `0x2a40320`'s and is not
  re-run), the B-tree form of the token index (`0x2391040`), how the index is filled, byte
  identity, and every progress gate. No byte window is registered.

## Why

`RE-012-info-token-annotations-115` compared the reader's bytes and read its branches (sort
thresholds 2 and 21, reduction keeping the last payload of a sorted run, VecDeque up to 64 rows
and BTreeMap above), but did not run it or its reply. info-api writes a sorted array; whether
#115's answer is the same array for both stores, with the same row filter, was open.

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-token-concise-annotations-115
python3 "$p/verify.py"      # re-runs replay.py from #115 (about 3 s), then the info-api test
bash "$p/controls.sh"       # three source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` imports `RE-015-i3921-token-annotation-115/replay.py` (machine, allocator, served
`clock_gettime`, the two packet-local instruction forms, the state builder). Additional stub:
`core::option::unwrap_failed` (GOT `0x64df830`) records its location and stops the run. The
run also requires the large sort `0x4f3baa0` (GOT `0x64e7fb8`) to be reached exactly when more
than 20 rows are collected.
The token index at exchange `+0x2f8` is a VecDeque `{cap, ptr, head, len}` of 24-byte entries
(16-byte key, token as the value), as `RE-012-info-token-annotations-115` read it. Its stdout is
`observations.txt`; it writes `vectors.tsv` (14 rows).

## Evidence

14 index cases over the token-annotation states (five rows, annotations on tokens 0..3) and three
wide states (64, 70 and 70 rows, every token annotated, the four annotations in turn):

- Rows: every index entry whose token has class 0 and an annotation, sorted by token, duplicates
  merged. Index order, a wrapped ring (`cap 5, head 3`), duplicates (`[3,3,1,0,1,2]`) and token 4
  (no annotation) give the same sorted rows; an excluded or outcome-linked token is skipped
  (`excluded leaf {1,3}` -> tokens 0 and 2; `token 2 -> outcome 7` -> 0, 1, 3).
- An index entry past the token rows panics (`core::option::unwrap_failed`, GOT `0x64df830`,
  called at `0x294cc59` with location `0x64768d8`, l1/src/spot_meta.rs), after the class test.
  A well-formed state never has one.
- 64 rows (index given in descending order; the large sort `0x4f3baa0` runs) build the
  VecDeque; 65 and 66 rows (the latter from 68 entries with two duplicates) build the BTreeMap
  (store word 0 = i64::MIN). Both stores are answered with the same body form.
- Reply (selector, tag 0x31): 200, `[[token,{"category":...,"displayName":...,"keywords":[...]}],...]`.
  `displayName` is left out when absent, `keywords` when empty, and the description is never
  written. An empty index gives `[]`.

Mutation controls (`observations.txt`): iterator class test, iterator absent-annotation test,
reader sort threshold, reader VecDeque/BTreeMap threshold; each changes the vectors or fails the
run.

## Comparison with info-api

`src/info-api/tests/token_concise_annotations_115.rs` reads `vectors.tsv`. For each case it fills
`token_annotations` with the annotated tokens the index lists (info-api has no token index; its
map stands for them) and `hidden_tokens` with the state's non-zero-class tokens, then posts
`tokenConciseAnnotations`. Status and body equal the #115 bytes on 13/13 cases, including both
BTreeMap cases. The panic case is counted, not compared. `controls.sh` applies three source
faults: hidden tokens listed, empty keywords written, description written. Each fails the test.

## Unknown and limits

- The meaning of the index's 16-byte key and how the index is filled are not traced; a token
  the index does not list is not answered by #115, which info-api models only through the
  contents of `token_annotations`.
- The B-tree form of the index (cap word i64::MIN, iterator `0x2391040`) is not run.
- The closure `0x2a5b250` and the futures around it are not run (anchored in the query map).
- No gate change requested.
