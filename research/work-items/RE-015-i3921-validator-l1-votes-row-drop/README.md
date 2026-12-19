RE-015 / 3921: validatorL1Votes row destructor below the info reply selector
==========================================================================

- Component ID: info-api (1 FDE, 1,022 B newly registered)
- Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
- Source base: origin/main 330a1f9c11; harness derived from RE-015-node115-info-api-response-selector
- Claim status: observation for the byte comparison; inference for type and field names
- Scope: the row destructor 0x2ee8d20..0x2ee911e and the corrected stand-in types the walk needs to reach it. No other
  window is claimed, and no progress gate is requested.

The response-selector packet left the ValidatorL1Votes row destructor 0x2ee8d20 open, because its harness used the
stand-in `Heavy<16, 0>` (200 B) for the row. This packet keeps that harness and selector walk and replaces the
stand-in with a row built from the vote action type of RE-001-node115-alt-vote-ordering (`src/action.rs`, included by
path, unchanged). The rebuilt `drop_in_place::<ValidatorL1Vote>` equals the complete FDE outside its relocation fields:
1,022 B, 152 relocation bytes, 0 other differences. Its 12-entry jump table has the node's offsets.

Observed
--------

- The selector 0x2f00c30 drops the ValidatorL1Votes payload through 0x2f02100, a `Vec` destructor that steps
  0xe0-byte rows (`lea r12, [rdi+0xe0]` at 0x2f02126, `imul rsi, rax, 0xe0` at 0x2f02142) and calls 0x2ee8d20 on the
  normal path (0x2f02130) and the unwind path (0x2f02190). 0x2f02100 is registered by
  RE-001-node115-foundation-vec-drop-variants; with the 224-byte row it now equals the rebuilt `Vec` destructor too.
- 0x2ee8d20 reads a niche discriminant from +0x20 (`movabs rax, 0x7ffffffffffffff3`), switches through the 12-entry
  table at 0x64254c, drops the variant, and only then tests the word at +0 and tail-calls the `BTreeMap` destructor
  0x2f0c9d0 on +8. The vote action is therefore dropped before the voter set, and its 176-byte layout sits at +0x20.
- 0x2f0c9d0 walks leaves whose length is the u16 at +0xe6 and whose edges start at +0xe8: 8 + 11 x 20 = 0xe4, so key
  plus value is 20 bytes, an `Address` set. The rebuilt `BTreeSet<Address>` destructor equals it (845 B).
- The walk then follows the action destructors into code that other packets registered, for example the harness's
  Template, PricedTemplateInstance and TemplateInstance destructors at 0x2ee8450, 0x2ee8c50 and 0x2ee92c0. All of them
  are equal, and none is claimed again here.

Stand-ins corrected so the walk stays one-to-one
------------------------------------------------

The node uses 0x2f0c9d0 from four places. The response-selector harness gave three of them a `BTreeMap<u64, u64>`
(leaf length at +0xba), which compiled to one symbol whose body differs from 0x2f0c9d0, so its walk stopped there.
Once the row reaches 0x2f0c9d0 as `BTreeSet<Address>`, those three must use the same type, or one node body meets two
rebuilt symbols:

| Caller | Before | Now |
| --- | --- | --- |
| selector arms at 0x2f01336, 0x2f01659 (multi-sig signers) | `Signers(BTreeMap<u64, u64>, u64)` | `Signers(BTreeSet<Address>, u64)` |
| 0x2f03ca0 / 0x2ee8420 (vault summary relationship) | `Parent(BTreeMap<u64, u64>)` | `Parent(BTreeSet<Address>)` |
| 0x2ee16e0 (PerpDex u64-keyed map) | `Map<u64, BTreeMap<u64, u64>>` | `Map<u64, BTreeSet<Address>>` |

These callers stay equal with the new types. The public API shapes (`authorizedUsers`, vault `childAddresses`, PerpDex
`subDeployers`) are consistent with address sets, but the names are inferred.

The perpCategories payload destructor 0x2f02db0 calls 0x2f0cdf0, which has the code of `BTreeMap<String, String>`'s
destructor (248 B). The old `Entries<(String, String)>` tree compiled to a 235-byte `BTreeSet<(String, String)>`
destructor that differs. The harness now uses `Pairs<String, String>`, a tree map or ring of pairs. 0x2f02db0 stays equal,
and 0x2f0cdf0 and its iterator 0x2f0a120 become equal.

Walk totals: 115 node functions reached with equal code (98 before), 60 with different code (63 before), and none lost.
The 17 gains are 0x2ee8d20, 0x2f02100, 0x2f0c9d0, 0x2f0cdf0 and 13 alloc or action destructors below them. Only
0x2ee8d20 was unregistered. `records.json` keeps the full `walk` lists.

Inferred or unresolved
----------------------

- Field names and the meaning of the two plain words at +0xd0..+0xe0 are inferred. The +0 word acts as an `Option`
  tag for the voter set. The destructor does not distinguish `Option<BTreeSet<_>>` from other single-owner
  two-state forms.
- Folded body: 0x2f0cdf0 is reached from the perpCategories map (`BTreeMap<String, String>`) and from TemplateInstance
  maps (`BTreeMap<Text, Text>` in the action types). The node has one body and the harness has two equal symbols.
  Making both `Text` creates the opposite problem: one rebuilt `VecDeque` destructor then meets two node bodies,
  0x2ee19e0 and 0x2ee1dc0. verify.py records 0x2f0cdf0 under `walk.folded` and does not follow it. It also checks
  that no claimed function calls a folded body.
- OutcomeTemplates: 0x2f03a30 drops 0x98-byte rows through 0x2ee7bc0, a copy of the Template destructor. A trial
  with `Vec<Template>` made both equal. The harness emits one Template destructor, but the node has two (0x2ee7bc0
  and 0x2ee8450), so the trial broke the one-address-per-body rule. It is not kept, and OutcomeTemplates still uses
  `Heavy<7, 0>`.
- Kept counterexample: declaring the voter set first, with `#[repr(C)]`, gives a 70-byte row destructor. That version
  calls an out-of-line action destructor and drops the set first. Drop order follows declaration order, so the node
  declares the action before the set.

Reproduce
---------

Requires rustc 1.95.0 on Linux x86-64, binutils nm and the crates in `harness/Cargo.lock`. The build is offline
once they are fetched. No captured code is executed.

    (cd research/work-items/RE-015-i3921-validator-l1-votes-row-drop && sha256sum -c MANIFEST.sha256)
    python3 research/work-items/RE-015-i3921-validator-l1-votes-row-drop/verify.py --rebuild --self-test
    python3 -m unittest tests.test_info_api_validator_l1_votes_row_drop_115 -v

`--rebuild` compiles the harness and requires identical bodies, records, jump tables and walk lists. `--self-test`
must reject 12 corruptions: target digest, a flipped body byte, a dropped or moved relocation, a shortened extent, a
changed source digest, a missing record, a changed selector or row jump-table entry, the `Vec` destructor removed
from the walk, a moved relocation destination, and the allocator renamed to the unwinder. Output is in
[offline.log](offline.log).

Next question: which payload layouts make the 60 reply serializers that still differ (0x2ead460..0x2f00880) equal?
Those serializers use opaque payloads in this harness.
