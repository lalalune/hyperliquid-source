# RE-015 #3921: what node #115 answers for a tokenAnnotation request

- Component ID: RE-015 `info-api` ([#3921](https://github.com/lalalune/hyperliquid-source/issues/3921)), behavior gate.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit: based on `origin/main` at `c49a61bd9a`, which includes
  `RE-015-i3921-perp-annotation-115`; this packet reuses its machine, annotation layout and the
  reply selector of `RE-015-i3921-info-reply-bytes-115`. No reference source for the node code.
- Claim status: observation for the closure results and the reply status and body bytes, and for
  the outer future's forwarding (interpreted from #115 by `replay.py`); observation from static
  anchors for the service arm and the future chain; observation for the info-api comparison.
  The state (token rows, excluded set, outcome links) is a model (see limits).
- Scope included: request 46 (`tokenAnnotation`) from the service arm `0x2976a32` to the request
  closure `0x2a40320` (2,464 B, FDE `0x2a40320..0x2a40cc0`; it holds the whole query, the query
  map lists no separate state reader) and its callees: Instant::now `0x5c842e0`, the duration
  helper `0x5c84210`, the token class `0x3c07600` (FDE `0x3c07600..0x3c077a0`, GOT `0x64e4ec8`),
  the error drop `0x29ec3c0` and the annotation clone `0x2f04f70`; the outer future `0x2981000`
  (vtable `0x6442e70`) and its inner future `0x2978b40` (vtable `0x6442c60`); the reply selector
  `0x2f00c30` on each result. info-api change: `InfoStateSnapshot::hidden_tokens` and the
  `tokenAnnotation` and `tokenConciseAnnotations` arms of `handler.rs`.
- Scope excluded: how annotations are set (`0x3c4a260`, `RE-004-token-annotation-115`), the
  hashed (two or more entries) lookups of `0x3c07600` (`0x47172c0`, `0x3ed2180`, `0x3ed2280`),
  the tracing branch for a request slower than 3.0 s (`0x2a40736`), byte identity, and every
  progress gate. No byte window is registered.

## Why

The perp-annotation packet's successor question: info-api answered `tokenAnnotation` with the
annotation stored under the token for any token, and listed every stored token in
`tokenConciseAnnotations`. The query map lists the closure `0x2a40320` as unregistered with no
state reader.

## Reproduce

From the repository root, Python 3.12.3, Capstone 5.0.7, rustc/cargo 1.95.0:

```sh
p=research/work-items/RE-015-i3921-token-annotation-115
python3 "$p/verify.py"      # re-runs replay.py from #115 (about 20 s), then the info-api test
bash "$p/controls.sh"       # four source faults, each must fail the test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`replay.py` runs code from the pinned ELF through `tools/x86_115.py` with the machine, allocator
and annotation builder of `RE-015-i3921-perp-annotation-115/replay.py` (imported); the ELF is read
as data and never executed. Served: jemalloc `malloc`/`realloc`/`sdallocx`, libc `mem*`, `bcmp`
and `clock_gettime` (GOT `0x64e1248`, fixed CLOCK_MONOTONIC time, so every measured duration is
0). Recording stubs: the lag histogram `0x4771f70` (GOT `0x64e7058`) and the counter `0x1562120`
(GOT `0x64e1028`). Two instruction forms the shared interpreter lacks are added in this packet
only (`tools/` is unchanged): the 32-bit `cvtsi2sd` of a Duration's nanoseconds (`0x2a4059d`,
`0x2a407dc`) and the read-lock release `lock xadd [rdi], rax` (`f0 48 0f c1 07` at `0x2a4051d`,
`0x2a40af6`). In the poll part only, the inner poll `0x2978b40` and its destructor `0x29ec2e0`
are recording stubs. Every clone must be consumed by the reply, and the read lock word at state
`+0x6a8` must be 0 again. Its stdout is `observations.txt`; it writes `vectors.tsv` (90 rows).

## Evidence

All addresses are static VAs; instruction bytes are in `observations.txt`.

1. Closure `0x2a40320` (argument: state, a label, the token as a 64-bit word), interpreted on five
   0x158-byte token rows (exchange `= [state+0xb00]`, rows `[exchange+0xb0]`, count
   `[exchange+0xb8]`), annotations on tokens 0..3 at row `+0x80` (word 0 = i64::MIN for none,
   token 4), over nine states: plain; excluded set {1,3} in one leaf; excluded set {0,2,3} as a
   height-1 B-tree (root at `exchange+0xd8+0x1b8`, height `+0x1c0`, keys u64 from node `+8`, length
   u16 `+0x62`, edges `+0x68`); token 2 linked to outcome 7 (one-entry IndexMap at
   `exchange+0xd8+8`, key `+8`, value `+0x10`) with no outcomes, outcome 7 present and outcome 8
   present (one-entry IndexMap at `+0x98`, key at entry `+0x98`); token 4 linked; and the timed
   path (state `+0x120/+0x128` a Some Instant) with lag threshold `+0x118` 0 and 5. Ten tokens
   each: 0..6, 2^32, 2^32+2, 2^64-1. The rule read from the run:
   - `token >= count` (64-bit `cmp rsi, [rbp+0xb8]` at `0x2a40466`): None;
   - otherwise `0x3c07600(exchange+0xd8, token)`; a class other than 0 (in the excluded set:
     1; linked to an outcome: 2 if that outcome is present, else 1) builds error 0xfa, drops it
     (`0x29ec3c0`) and answers None;
   - otherwise the row's annotation: None when absent, else `Some(clone)`.
   There is no error result: the closure writes a 0x60-byte `Option<Annotation>`. 90 vectors:
   28 Some, 62 None; all equal `model()`. Both the untimed and the timed path (`0x2a408bb`) give
   the same answers; with a non-zero threshold the timed path also calls `0x4771f70` on state
   `+0x28` (recorded).
2. Each result is passed to the reply selector `0x2f00c30` with tag 0x30, as the service stores
   it (`0x29745b3`). The selector, run from #115 bytes, answers 200 with
   `{"category":...,"description":...,"displayName":...,"keywords":[...]}` (`keywords` left out
   when empty, `displayName` left out when absent) or `null` (`vectors.tsv`).
3. Outer future `0x2981000`, first poll: it boxes `{future+0x28, +0x10, +0x18, +0x20}` (0x28 bytes,
   inner vtable `0x6442c60`), polls it; a ready result (Some or None) is copied out, the box is
   dropped and freed, state byte 1; Pending (word 0 = `0x8000000000000001`) keeps the box, state 3.
4. Chain and service (static anchors and RELATIVE relocations): the service arm boxes the future
   with `0x297c6e0` and vtable `0x6442e70` and polls it at `0x2973ab3`; the only test of the result
   is the Pending niche (`0x2973ac8`), then reply tag 0x30 (`0x29745b3`). The inner poll passes the
   Arc data (`lea rax, [rsi+0x10]` at `0x2978b66`) to the span wrapper `0x29cfa90`, which calls the
   closure at `0x29cfb0a` and `0x29d02ae`.

So `tokenAnnotation` is always answered 200: the annotation, or `null` for a token beyond the
token rows, a token whose class is not 0 (excluded or outcome-linked), or a token without one.

## Comparison with info-api

`src/info-api/tests/token_annotation_115.rs` reads `vectors.tsv` and posts each token to
`InfoApiServer` with the same four annotations in `token_annotations` and the state's non-zero
class tokens in the new `hidden_tokens`: status and body equal the #115 status and body bytes on
90/90 vectors. Before this change the 8 vectors that ask for an annotated hidden token were
answered with the annotation. info-api has no token rows; a token beyond them has no stored
annotation, which gives the same `null`.

`tokenConciseAnnotations` now skips `hidden_tokens` too: its iterator `0x294cb00` skips tokens
whose `0x3c07600` class is not 0 ([RE-004-i3908-b17-balance-row-and-token-extras](../RE-004-i3908-b17-balance-row-and-token-extras/README.md),
tied to the concise reader in [RE-012-info-token-annotations-115](../RE-012-info-token-annotations-115/README.md)).
That reader is not re-run here; the test checks only that the skip is applied.

Mutation controls: `replay.py` re-runs with eight patched instructions (count compare, class
test, absent-annotation test, row size, the set-hit class, the linked-key compare, the
one-outcome `inc al`, the timed path's class test) and one in the outer poll (Pending niche);
each changes the vectors or fails the run (`observations.txt`). `controls.sh` applies four source
faults (no class test, class test inverted, a wide token truncated to 32 bits, concise list
unfiltered); each fails the test.

## Unknown and limits

- The modelled state keeps only the fields the closure and `0x3c07600` read; maps with two or
  more entries use hashed lookups that are not modelled here (`RE-004-i3908-spot-send-body-checks`
  runs them for spotSend).
- info-api stores hidden tokens as one set; the snapshot builder that fills it from the exchange's
  excluded set and token -> outcome map does not exist yet.
- The class value (1 or 2) is not visible in the answer; only "not 0" matters here.
- Only the first poll of `0x2981000` is interpreted.
- No gate change requested.

Next question: `tokenConciseAnnotations` (`0x2cfa3f0` -> `0x2381930`) run end to end from #115
bytes on the same rows, comparing row order and the concise writer with info-api.
