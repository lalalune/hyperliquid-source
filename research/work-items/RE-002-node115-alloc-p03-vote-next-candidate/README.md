RE-002-node115-alloc-p03-vote-next-candidate
=============================================

Status: **partial, unmatched same-extent candidate.** Node 115 FDEs 0x26707f0 and 0x364fda0 (7,036 bytes each) are
alloc `<DedupSortedIter<K, V, vec::IntoIter<(K, V)>> as Iterator>::next` for `BTreeMap::from_iter` over
VoteGlobalAction rows, with the derived `VoteGlobalAction::eq` inlined. A Rust 1.95.0 rebuild has the same length
and 6,782 of the 6,808 bytes outside its 57 relocation fields equal to each copy. The 26 other bytes are 16
instructions in the two `Vec<User>` compare loops of variant `L`: the rebuild and the node do the same loads
in the same order but assign rcx and rdx the other way round. Two windows, component foundation (as the
registered callers), dependency rust-alloc. Not byte identity.

Target: Linux x86-64 hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (compare.py; raw output in offline.log)
----------------------------------------------------

| FDE | Bytes | Outside relocations equal | Relocation fields | Direct call site | Caller window |
| --- | ---: | ---: | ---: | --- | --- |
| 0x26707f0 | 7,036 | 6,782 / 6,808 | 57 | 0x1cf7452 | node115-p02-decode-1cf7290 (bulk_push) |
| 0x364fda0 | 7,036 | 6,782 / 6,808 | 57 | 0x356f382 | node115-p02-decode-356f1c0 (bulk_push) |

- The two node copies have the same differing ranges against the rebuild, so they make the same register choice.
- `compare.py --show` lists the 16 differing instructions (offsets 0x810 to 0x8b5); every other instruction has the
  same mnemonic and operands apart from branch, call and rip-relative fields.
- Not compared: the targets behind the relocation fields (callees, GOT slots, the switch table) and the exception
  table. The callee list was read by eye against the node (13 L1Map eq helpers, two `btree::map::Iter::next` calls,
  eq of ValidatorL1VoteAction, OutcomeDeployOperation, RateCurve and BoleAmount, key, value and row drops); this
  packet does not check it.

Source
------

- `probe/vo`: the crate of RE-001-node115-alt-vote-ordering (its `src/lib.rs` with the modules made public, the
  modules read through `#[path]` from that packet), so `VoteGlobalAction` is the type whose derived eq and cmp that
  packet matched.
- `probe/pr` (MIT): `BTreeMap::from_iter` over `(VoteGlobalAction, (L1Map<Address, u64>, L1Map<Address, ()>))`
  rows, the same for `(ValidatorL1VoteAction, Vote)` rows (Vote from RE-001-node115-alt-vote-maps), and one
  `BTreeMap::insert` user; ThinLTO, overflow checks, 4 codegen units. The value type is a layout stand-in
  (64 bytes, two L1Maps with 32- and 20-byte rows, as the value drop window node115-l1pair-variant-26ab800 reads).

Inferences
----------

- The inlining split (the node calls ValidatorL1VoteAction::eq and OutcomeDeployOperation::eq, inlines
  `BTreeMap::eq` but calls `Iter::next`) follows from the unit context: the node unit also holds the
  ValidatorL1VoteAction next (0x2672ee0, which calls the same ValidatorL1VoteAction::eq 0x26f8840) and the
  VoteGlobalAction map insert path. The rebuild only reaches the node length with both kinds of rows and an insert
  user, at 4 units.
- The rcx/rdx swap is the same in both node copies, which sit in different crates, so it is likely a property of
  the source rather than of the unit context. Exploration (not reproduced by the committed scripts) did not
  change it: other unit counts; extra users (BTreeSet<u32> iteration, key and value drop pointers, slice, Vec and
  User eq pointers); element types User(H160), User([u8; 20]) and User in the foreign base-types crate; a zip-based
  and an iterator-eq-based UnvalidatedVec eq.

Unknowns
--------

- The source form of the user lists in variant `L` that gives the node register choice.
- The real value type (alt_state_decode ValueState per the caller label) beyond its size and drop layout.

Reproduce
---------

    python3 -B research/work-items/RE-002-node115-alloc-p03-vote-next-candidate/compare.py              (stored body)
    python3 -B research/work-items/RE-002-node115-alloc-p03-vote-next-candidate/compare.py --build DIR --show
    python3 -B research/work-items/RE-002-node115-alloc-p03-vote-next-candidate/register.py
    python3 -B research/work-items/RE-002-node115-alloc-p03-vote-next-candidate/refresh.py DIR   (log and manifest)
