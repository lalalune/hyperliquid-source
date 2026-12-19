# RE-010 #3924 · the l1 vote tracker chain with the real chain-set selectors behind 0x4224b30

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`). This follows
  [RE-010-node115-vote-tracker-live-signers](../RE-010-node115-vote-tracker-live-signers/README.md), which stubbed the
  protected-key lookup 0x46f3fc0 and wrote a fixture set into the chain-3 LazyLock 0x64fdb90. The lookup now runs on
  target bytes, using the selector harness of
  [RE-008-i3928-protected-set-selectors-emulation](../RE-008-i3928-protected-set-selectors-emulation/README.md), which
  is reused, not redefined. Lane i3928 asked which selector 0x4224b30 uses.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `1449c0a563`. Only static ELF reads and `tools/x86_115.py` were used; the node was not
  executed.
- Claim status:
  - **Observations**: the 12 witness instructions, the slot bindings, the six selector sets, every row of
    [chain.tsv](chain.tsv) and the controls.
  - **Inferences**: the labels selector A / B, the chain names and "protected", all taken from the i3928 packet.
- Scope included: the tracker chain of the live-signers packet, with 0x3691520, 0x4224b30, 0x4224130, 0x3f0e460 and
  their callees, run with:
  - selector A 0x46f3fc0 (slot 0x64e5be8);
  - std `Once::call` 0x5c87d50 and the LazyLock closure 0x46dc4d0;
  - the static initialisers 0x46e83c0, 0x46e7ff0, 0x46e87c0 and 0x46e7ec0 with their B-tree callees (the i3928
    `REAL` set).
- The .data window 0x64fdb30..0x64fdbd0 starts from its file state (state words 3) before every scenario.
- Stubs: the same as the live-signers packet, minus the protected-key stub.
- Scope excluded: chain 0, where both selectors panic with `invalid chain` (shown in the i3928 packet); byte identity.

## Reproduce

```bash
p=research/work-items/RE-010-node115-vote-tracker-chain-selectors
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives chain.tsv, 3 byte-patch controls (~2 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test vote_tracker_live_signers_115 -- --nocapture)
```

Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

**Which selector.** 0x4224b30 inlines selector B 0x46f40b0 at both of its protected-set reads.

- At 0x4224b4e and 0x4224ca0 it tests `cmp $0x3,%bpl`.
- For chain 3 it reads the LazyLock state word 0x64fdba8 and takes the set at 0x64fdb90. A state other than 0 goes
  through `Once::call` (slot 0x64df9f0) with the closure vtable 0x6493680.
- For any other chain it calls slot 0x64e5be8, which is selector A 0x46f3fc0.

0x46f40b0 has the same shape: `cmp $0x3,%dil`, the same state word and set, then `jmp *0x64e5be8`. So the builder
reads selector B's set:

- chains 1 and 2: the selector-A set (4 keys each);
- chain 3: the selector-A set plus `66be52ec79f829cc88e5778a255e2cb9492798fd` (5 keys).

The sets are taken from the i3928 packet's own selector run (`run_selectors`), and printed in offline.log.

**Chain** ([chain.tsv](chain.tsv)): 5 scenarios on chains 1, 2 and 3, 40 rows (5 setup rows, 35 votes: 3 `ok:1`, 11
`ok:0`, 21 `err:0x98`).

- Owners: o10..o40 plus the first key of each chain's selector-A set (sandbox `7db9972a…`, testnet `172054cf…`,
  mainnet `5ac99df6…`) and the wrapper key `66be52ec…`.
- Each owner is staked 60/600, has a record (signers se1..se4) and no self-delegation. The minimum is 25, and only o30
  and o40 meet it.
- A real key opens an entry only on a chain whose builder set holds it:
  - sandbox on chain 1 and testnet on chain 2;
  - on chain 3, both mainnet and the wrapper key.
- The wrapper key, which only selector B holds, is refused (0x98) on chains 1 and 2 and admitted on chain 3. So the
  vote path admits the wrapper key, while the jailing paths read selector A and do not exempt it (i3928).
- The other protected keys of the set have no record, so the top-up puts them in the active map under their own
  address with equal weight. With cap 2 on chain 3, the protected owners take precedence and o30 and o40 are refused.
- Every builder output equals the RE-008 Python mirror given the chain's selector-B set. With the selector-A set, the
  mirror gives a different chain-3 map (6 signers instead of 7; checked in `verify.py`).

Byte-patch controls (each must change chain.tsv):

| Control | Rows changed |
| --- | --- |
| builder chain test 3 → 4 at 0x4224b51 and 0x4224ca3 (chain 3 then calls selector A) | 10 |
| first byte of the wrapper key immediate in 0x46e7ec0 (0x46e7fae) | 10 |
| first key byte of the chain-2 initialiser 0x46e87c0 (0x46e8813) | 25 |

## Implementation and comparison

No model change was needed: node115-staking's `protected_validators` is already the selector-B set (lane i3928), and
`l1_vote::live_active_signers` reads it. `src/action-dispatch/tests/vote_tracker_live_signers_115.rs` now also
replays this chain.tsv (owner names `o<40 hex>` are real addresses), with `protected_validators` set to the
`protected` list of the setup row. All 40 rows agree (`real_selector_chain_matches_interpreted_node`).

Model controls on this table:

| Control | Rows that disagree |
| --- | --- |
| `SelectorA` (selector A's set, from the setup row's `a_set`), all on chain 3 | 10 |
| protected keys ignored | 30 |
| self-delegation minimum ignored | 31 |
| cap ignored | 12 |

The original table still passes (97 rows).

## Results and limitations

40 rows; 3 binary controls and 4 model controls detected. No gate change and no byte-window credit. The stub of the
earlier packet is now covered by real selector code; that packet's own table is unchanged.

Open item and next question: give `HandlerContext` a staking view (state, delegations, live row cap, chain) and call
`tracker_vote_live` from arm 21 with `VoteKey` keys
([RE-010-node115-vote-key-order](../RE-010-node115-vote-key-order/README.md)).
