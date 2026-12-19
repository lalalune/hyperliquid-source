# RE-010 #3924 · the l1 vote tracker key order 0x452b0a0 on 72 votes (all seven variants, all 13 O kinds)

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`). The tracker 0x3691520 looks a vote up in
  its map with the entry search 0x3cc87b0, whose compact-row search 0x4555d80 calls 0x452b0a0 and whose B-tree search
  0x35bfc20 inlines the same compare. The earlier tracker packets keyed every entry by a D text vote and left the
  keys of the other variants open ([RE-010-node115-vote-tracker-record](../RE-010-node115-vote-tracker-record/README.md),
  open item "key order between two non-text variants").
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `1449c0a563`. Static ELF reads and the offline interpreter `tools/x86_115.py` only;
  the node was not executed.
- Claim status:
  - **Observations**: the FDE extents, the two jump tables, the 17 witness instructions, the field offsets read by
    each arm, every row of [pairs.tsv](pairs.tsv) and the byte-patch controls.
  - **Inferences**: the variant and field names, taken from `ValidatorL1VoteAction` / `OutcomeDeployOperation` in
    `src/node115-alt-trading-action-serialize` (`vote_global.rs`, `outcome.rs`) and the serializer packet
    [RE-010-i3912-validator-l1-vote-serializers](../RE-010-i3912-validator-l1-vote-serializers/README.md); that
    the order is `derive(Ord)` (it equals declaration order on every interpreted pair).
  - **Not derived**: the order inside the five compares listed under scope excluded.
- Scope included: 0x452b0a0 (exact FDE 0x452b0a0..0x452bacb, 2,603 B), the `OutcomeArgs` compare 0x458b180 (265 B)
  and the `TemplateInstance` compare 0x4505080 (94 B), all interpreted; memcmp (slot 0x64dfb50) is a Python stub.
- Scope excluded (entering one ends the pair as `unmodelled:<va>`): the text-map compare 0x3d1af20, the hint-map
  compare 0x3d1b7a0, the settlement-set compare 0x38ff720, the template compare 0x457d640 and the template-instance
  vector compare 0x4545280. Byte identity is not attempted; no byte window is claimed.

## Reproduce

```bash
p=research/work-items/RE-010-node115-vote-key-order
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives votes.tsv and pairs.tsv, 10 byte-patch controls (~3 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test vote_key_order_115 -- --nocapture)
```

Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

**Call convention.** 0x452b0a0(x, y) returns `y.cmp(x)` as a byte (1, 0, 0xff): the variant of rsi is compared
against the variant of rdi (`cmp %r11,%r9` at 0x452b0e1, `setl`/`setg`), and the tail calls swap the two pointers
before entering 0x458b180 / 0x4505080. The compact-row search passes the searched key in rdi and the row in rsi
(0x4555e46) and keeps the lower half when the answer is 1 (`cmp $0x1,%al`, 0x4555e4e), so rows are kept in
ascending order of this compare. The table calls it as (rdi = b, rsi = a), so each row is `a.cmp(b)`.

**Variants.** The outer index is `word - 0x800000000000000d` for a word above 0x800000000000000c and 5 (O)
otherwise (0x452b0b4..0x452b0dd); the jump table at 0x7d3764 sends D, Q, C, P, G, O, E to 0x452b24b, 0x452b1b6,
0x452b153, 0x452b0fe (P and G share it), 0x452b0fe, 0x452b1f3 and 0x452b286. Fields, in compare order:

| Variant | Compare order (offsets in the 0xb0-byte vote) |
| --- | --- |
| D | text (ptr +0x10, len +0x18): bytes, then length |
| Q | user +9 (20 bytes), then flag +8 |
| C | name text, then user +0x20 |
| P, G | text, then flag +0x20 |
| O | kind, then the kind's fields (below) |
| E | token u64 +8 (unsigned, `seta` at 0x452b291), then +0x10, +0x24, +0x38, +0x4c (20 bytes each) |

**O kinds.** Kind = `word ^ i64::MIN` for a negative word, else 8 (0x452b1f7..0x452b205): the dataful kind
(`RegisterTemplateGroup`, whose first word is its template id's capacity) ranks between 7 and 9. Table 0x7d3780:

| Kind | Fields in compare order |
| --- | --- |
| 0 RegisterTokensAndStandaloneOutcome | 0x458b180 on +8: quote token +0x60, then four texts (+0x08, +0x20, +0x38, +0x50 of the args) |
| 1 RegisterTokensAndQuestion | quote token +0x80, four texts (+0x10, +0x28, +0x40, +0x58), then the pairs vector (ptr +0x70, len +0x78, 0x30 B per pair): pair by pair, then count |
| 2 SettleOutcome | outcome +0x98, then six texts (+0x10 .. +0x88) |
| 3 SettleQuestion2 | question +0x38, then the set at +0x40 (0x38ff720), then two texts |
| 4, 6 Change{Outcome,Question}Description | u64 +0x20, then the text |
| 5 RegisterAndAssociateNamedOutcome | question +0x70, then 0x458b180 on +8 |
| 7 RegisterTemplate | 0x457d640 on +8 |
| 8 RegisterTemplateGroup | 0x457d640 on +0, then the template vector (ptr +0xa0, len +0xa8, 0x98 B each) |
| 9 RegisterStandaloneOutcomeFromTemplate | id text +0x10, then the map +0x38 (0x3d1af20), then the fee text +0x28 |
| 10 RegisterQuestionFromTemplate | as 9, then the instance vector (0x4545280) |
| 11 RegisterAndAssociateNamedOutcomeFromTemplate | question +0x40, then 0x4505080 on +8 (id text, then map 0x3d1af20) |
| 12 SetSubDeployers | elements (ptr +0x10, len +0x18, 0x16 B: allowed +0, variant +1, user +2) compared variant, user, allowed; then count |

So every field takes part, in declaration order: kind 12 compares the variant byte (+1) before the allowed byte
(+0) although it is stored after it.

**Pairs** ([votes.tsv](votes.tsv), [pairs.tsv](pairs.tsv)): 72 votes (5 D, 4 Q, 4 C, 4 P, 4 G, 7 E and 44 O covering
the 13 kinds) and all 5,184 ordered pairs: 2,555 `-1`, 60 `0`, 2,555 `1` and 14 `unmodelled` (0x38ff720,
0x3d1af20, 0x457d640). Every row equals the Python mirror `model` (declaration-order key; it must also predict each
`unmodelled` row). The interpreted rows are antisymmetric and `0` only for a vote against itself. Findings for the
tracker: a P and a G vote with the same text and flag are different keys, as are two P (or G, Q) votes that differ
only in the flag; an E token above i64::MAX sorts after smaller tokens; the dataful O kind sorts between kinds 7
and 9.

Byte-patch controls (each must change pairs.tsv):

| Control | Pairs changed |
| --- | --- |
| last dataful word 0x...0c → 0x...0b (0x452b0c5) | 976 |
| Q user compared on 19 bytes (0x452b1c5) | 4 |
| P/G flag offset 0x20 → 0x21 (0x452b142) | 12 |
| E token signed (`seta` → `setg`, 0x452b292) | 12 |
| dataful O kind 8 → 7 (0x452b201) | 2 |
| kinds 4/6 number offset 0x20 → 0x28 (0x452b235) | 9 |
| kind 12 element stride 0x16 → 0x15 (0x452b3f8) | 5 |
| vector length tie-break `seta` → `setb` (0x452b972) | 28 |
| `OutcomeArgs` quote offset 0x60 → 0x68 (0x458b188) | 14 |
| kind 1 pair stride 0x30 → 0x28 (0x452b800) | 1 |

## Implementation and comparison

`src/action-dispatch/src/l1_vote.rs` (MIT) adds `VoteKey` (D, Q, C, P, G, O, E) and `OutcomeKey` (the 13 kinds)
with their field types, all `derive(Ord)` in the binary's compare order. The tracker functions are generic in the
key (`K: Ord`), so `VoteKey` is the key type for arm 21. Fields behind an uninterpreted compare are typed but their
order is an assumption, stated on the type: the text map as its entries in key order, the settlement set as its
elements in order, and `TemplateKey` as opaque bytes.

`src/action-dispatch/tests/vote_key_order_115.rs` (MIT) builds a `VoteKey` for each vote of votes.tsv and checks
`a.cmp(&b)` on all 5,170 interpreted pairs; for the 14 `unmodelled` pairs it checks that both are O votes of the
same kind. Model controls, each applied alone, change rows: Q flag before user (6), E token signed (12), P and G
as one variant (20), kind-12 elements in storage order (6), `OutcomeArgs` texts before the quote token (6), the
dataful kind ranked last (30), D texts longer first (10).

## Results and limitations

5,184 pairs on 72 votes; 10 binary controls and 7 model controls detected. No gate change and no byte-window credit.

Open items:

- The text-map, hint-map, settlement-set, template and template-vector compares (0x3d1af20, 0x3d1b7a0, 0x38ff720,
  0x457d640, 0x4545280) are not interpreted, so two O votes of kinds 3, 7, 8, 9, 10 or 11 that agree on their
  leading fields are not ordered here.
- Arm 21 in `selection.rs` still does not call the tracker; building a `VoteKey` from the action bytes and a staking
  view in `HandlerContext` remain.
- Next question: interpret 0x3d1af20 on compact and B-tree text maps (it orders kinds 9, 10 and 11), then wire arm
  21 to `tracker_vote_live` with `VoteKey` keys.
