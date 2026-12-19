# RE-010 #3924 · signer lookup 0x3c3d240: which validator a dataful O vote is recorded under

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`: the handler 0x2bef7b0 and its copies
  0x54cbc70 / 0x54cc2e0 call slot 0x64e4f18 → 0x3c3d240 for a dataful O vote; `l1_vote::voter` models it).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `5de5e7f0fb`. Static ELF reads and the offline interpreter `tools/x86_115.py`
  only; the node was not executed.
- Claim status: extents, offsets, the storage selector, the scan order, the stop on the first equal signer and the
  60-row table are observations from the bytes (interpreted, with the B-tree step 0x37c8560 interpreted too).
  Reading +0xd0 as the staking validator map (key = validator, value +0x3c = signer) is an inference carried from
  [RE-008-i3928-staking-signer-lookup-115](../RE-008-i3928-staking-signer-lookup-115/README.md) and
  `src/node115-base/src/l1_map.rs`; that L1Map keeps compact rows sorted comes from that model, not from this
  packet.
- Scope included: 0x3c3d240..0x3c3d47d (573 B, exact FDE, 148 instructions) and the iterator step
  0x37c8560..0x37c877c (540 B, exact FDE). Excluded: the staking code that builds or reorders the map. Byte
  identity is not attempted and no byte window is claimed.
- Prior work: [RE-010-node115-validator-l1-vote-handler](../RE-010-node115-validator-l1-vote-handler/README.md)
  stubbed this lookup and left "first or last matching validator" open. RE-008-i3928-staking-signer-lookup-115
  matched the sibling scan 0x3c3a3f0 at the byte level and asked whether 0x3c3d240 returns the same first
  matching key.

## Reproduce

```bash
p=research/work-items/RE-010-node115-signer-lookup-order
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv, 8 controls (~2 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test signer_lookup_order_115)
```

Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

Arguments: rdi is the 21-byte `Option<Address>` out, rsi the staking state, rdx the user's address. The only call
is 0x37c8560 (B-tree `Iter::next`, key in rax, value in rdx). There are no indirect calls. `verify.py` checks 12
witness instructions.

1. 0x3c3d251..0x3c3d25e: `neg` of the word at +0xd0 overflows only for i64::MIN. That value selects B-tree storage:
   root +0xd8, height +0xe0, length +0xe8. Any other word is the VecDeque capacity of the compact form: buffer
   +0xd8, head +0xe0, length +0xe8, rows of 0x70 bytes (`imul $0x70` at 0x3c3d2cf).
2. Compact rows are scanned from the head through the wrap: first `[head, min(head+len, cap))`, then `[0, rest)`.
   Each row compares 16 bytes at row +0x54 and 4 bytes at row +0x64 with the user, and the first equal row ends
   the scan (`je` at 0x3c3d373).
3. B-tree storage is walked by 0x37c8560 in key order. Each value compares +0x3c / +0x4c, and the first equal value
   ends the scan (`je` at 0x3c3d3fc). Node layout used by 0x37c8560: parent +0, values +8 (stride 0x58), keys
   +0x3d0 (stride 0x14), parent index +0x4ac, length +0x4ae, edges +0x4b0.
4. On a hit, 0x3c3d45b copies the 20 **key** bytes (the validator, not the signer) to out +1 and writes 1 to
   out +0. On a miss, only out +0 = 0 is written.

[cases.tsv](cases.tsv) has 60 rows. Each of 20 key-ordered scenarios runs in every form that fits: compact rows
(head 0), compact rows wrapped across the buffer end, one B-tree leaf (up to 11 entries), and a B-tree of height 1
or 2. Height 2 is used from 7 entries on, so matches land in the root, inner and leaf nodes. The scenarios are:

- empty, and one validator whose signer is the user;
- signers that differ from the user only in byte 0, 15, 16 or 19 (each side of the 16+4-byte compare);
- the user's address as a validator key whose signer is another address;
- two, three, six, seven, 13 and 25 validators with zero, one or two matching signers, at the first, middle and
  last positions.

Non-matching values carry the user's address at value +0x00 and +0x28, so an offset error is detectable. Four
more rows are storage-order probes: compact rows not in key order (`V02, V01` and `V03, V01, V02`). These states
are not reachable through the sorted L1Map.

Results: every key-ordered row returns the **first** matching validator in key order. All six near-miss signers
and the key-only case return None. The probes return the first matching row in storage order (V02 and V03), not
the smallest matching key. No row writes past out +21, and a miss writes only byte 0.

There are 8 corruption controls, and each must change the table:

| Control | Rows changed |
| --- | --- |
| `jno` → `jo` at 0x3c3d25e (storage forms swapped) | 41 |
| row signer offset 0x54 → 0x40 | 27 |
| row tail offset 0x64 → 0x60 | 25 |
| row `je` → `jne` at 0x3c3d373 | 35 |
| tree signer offset 0x3c → 0x28 | 16 |
| tree tail offset 0x4c → 0x48 | 14 |
| tree `je` → `jne` at 0x3c3d3fc | 23 |
| found flag 1 → 0 at 0x3c3d46b | 39 |

## Implementation and comparison

`l1_vote::voter` (and `digest_vote.rs`, through the same `HandlerContext::validator_signers`) uses
`BTreeMap::iter().find_map(signer == user)` and falls back to the user. The 56 key-ordered rows run through
`voter(0, USER, &map)` in the new test, `src/action-dispatch/tests/signer_lookup_order_115.rs` (MIT), and all
of them agree. The test also checks every row, the probes included, against a scan in storage order. It confirms
that the probes separate "first in storage order" from "smallest matching key". No model code changed. Only the
`voter` doc comment now states the established order.

There are four model controls, and the test asserts that each one disagrees with the table on at least one row:
last match, key compared instead of signer, only the first 16 signer bytes compared, and the signer returned
instead of the key. The full `action-dispatch` suite passes except `withdraw_emulated`, which fails the same way
on origin/main (the baseline from external PR #12245, relayed to lane i3917).

## Results and limitations

60 rows: 39 hits and 21 misses. All 8 binary controls and all 4 model controls are detected. This closes the
first-vs-last open item from RE-010-node115-validator-l1-vote-handler: with one or more matching signers, the
vote is recorded under the first match in storage order, which is key order for a sorted map. There is no gate
change and no new byte-window credit.

Open items:

- That every reachable compact state is sorted rests on the L1Map model (binary-search insertion). This packet
  does not interpret the staking writers.
- The tracker 0x3691520 (2,964 B) and apply 0x2913750 (2,585 B) behind the handler are still stubbed.
- Next question: interpret the tracker 0x3691520 on the handler's converted votes. When does it return byte 1,
  and what does it store per voter?
