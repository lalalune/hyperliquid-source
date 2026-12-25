# RE-011 #3917: which compiled function stands behind each bridge window

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.

A raw-equal body does not say which type a function was compiled for: generic code for two types can have the same bytes outside its
relocation fields, and those are read from #115. **Question 1:** 72 bridge rows carried a body that was compiled for another function. Is it the
instance that #115 has at that address? **Question 2:** which of the fields that so far had only a type have a compiled counterpart?

## 1. The reused bodies (`decisions.tsv`, `reused.tsv`)

Decided from what #115 itself has at the operands of the two places (`Pairs.differ`: callees, texts, constants, tables, panic Locations, followed
through functions of equal code) and from the compiled function of the right type.

| Decision | Rows |
|---|---:|
| edited library, not decided here | 7 |
| not a bridge type | 2 |
| right type | 51 |
| wrong instance | 18 |

6 of these rows are further copies found on the way; the content audit does not list them.

**Wrong instance: 18 rows, 7,103 bytes.** They now carry the body compiled for the right type (`placed.bin`, `rows.json`); the
old row is kept whole in `prior_candidate`.

| Windows | Type now compiled | Build |
|---|---|---|
| 0x25d5dd0 0x4469d20 | <BridgeEpoch as Deserialize>::deserialize from buffered content (serde ContentDeserializer, serde_json::Error) | pk-json-16 |
| 0x29209a0 0x44d4250 | <UsdcRouting as Deserialize>::deserialize from JSON text (serde_json 1.0.152) | pk-json-16 |
| 0x3017a40 0x34a6100 0x36d4a60 | drop_in_place::<UniqueKeyState<UserUsd, Validator, CValidator, ()>>, one entry of `deposit_votes` | pk-drops-6 |
| 0x301b320 0x34a66c0 0x36d58f0 0x3d56560 0x3d89f40 0x45303d0 | drop_in_place::<(u64, UniqueKeyState<(), Validator, NoVoter, ()>)>, one entry of `validator_set_finalized_votes` | pk-drops-6 |
| 0x367db10 0x367f830 | UniqueKeyState<block hash, Validator, CValidator, Signature>::serialize for rmp_serde with named fields, writer Vec<u8> | pk-writers-16 |
| 0x3681470 | UniqueKeyState<(), CValidator, CValidator, ()>::serialize for rmp_serde with named fields, writer Vec<u8> | pk-writers-16 |
| 0x38f5970 | drop_in_place of the guard of btree_map::IntoIter<u64, UniqueKeyState<(), Validator, NoVoter, ()>>, `validator_set_finalized_votes` | pk-drops-6 |
| 0x4530fe0 | drop_in_place::<[(u64, UniqueKeyState<(), Validator, NoVoter, ()>)]>, the entries of `validator_set_finalized_votes` | pk-drops-6 |

That the old body is of another instance follows from #115 alone: the two places call functions or name texts that differ (`where` in `reused.tsv`).
How sure the new type is differs (`type_evidence` in `rows.json`):

- 10 rows: **confirmed.** The new body equals #115 at an operand where the old body, compiled for its own window as well, does not.
- 8 rows: **read from #115 only.** 0x3017a40 0x34a6100 0x36d4a60 0x29209a0 0x367db10 0x367f830 0x3681470 0x44d4250. The body equals #115 outside its fields.
  For the three entries of `deposit_votes` (0x3017a40 0x34a6100 0x36d4a60) no build here gives the body of the old type (`withdrawal_signatures`), so
  there is nothing to compare with; an earlier version of this page called them confirmed, but had compared two builds of `deposit_votes`. For the other five
  the compiled callee through which the two instances differ has another body than the one in #115, so the compiled code does not confirm the type. What #115 shows:
  the text "struct variant UsdcRouting::PreferCctp" below 0x29209a0 and 0x44d4250; the writer of vote rows of 104 and 96 bytes (0x367a450) below 0x367db10 and
  0x367f830, and of 20 bytes (0x367a0f0) below 0x3681470. The body alone would fit both instances.

`instances.json` says how each of the 30 witnesses of `decisions.tsv` was reached.

**Right type: 51 rows.** "Right type" compares two places of #115; it does not say for which type the body in the registry was compiled. No body was
changed. Each row stands in one group:

- 5 rows have a compiled function in which every callee that differs between the two places is equal: 0x29205f0 0x2922950 0x2940b60 0x44d49c0 0x5b68680
- 5 rows differ only in a text or constant, and the compiled function has the one of #115: 0x2920cd0 0x2921010 0x443ec90 0x443f350 0x5ae16e0
- 15 rows: #115 has no operand that tells the two places apart, and the compiled function is not of another type: 0x24b7480 0x24c4190 0x24c8690 0x2920830 0x301cac0
  0x301df60 0x34a6ad0 0x34a72c0 0x36d7220 0x3cfb7c0 0x3d56e10 0x3d8a730 0x3d8aeb0 0x3f312a0 0x4530f10
- 15 rows have a compiled function, but at least one callee that differs between the two places is not compiled equal (column `not compiled equal`): 0x239d0b0
  0x25d5db0 0x293dae0 0x2dce370 0x4469d40 0x44d2d90 0x44d40e0 0x44d4580 0x44d50e0 0x44d5790 0x44f9bd0 0x536a740 0x559e320 0x5afc290 0x5b6aa70
- 7 rows: **the only compiled function is for another type** (section 3), the type is read from #115 only: 0x2decb90 0x301b5a0 0x301f8b0 0x34a6790 0x34a76d0
  0x3d8bc80 0x4532890
- 4 rows have no compiled function here. Their type is **inferred** from texts and callees in #115: 0x238d3e0 0x2390ab0 0x5135b30 0x513cba0

Corrected: 0x536a470 and 0x536a740 write `withdrawal_signatures` (votes with a signature: their voters are read by 0x513cba0), and 0x536b800 writes
`withdrawal_finalized_votes` (0x5135b30). Before, the first two were given without a signature and the last without a type for its votes.

## 2. Fields that had only their type (`instances.json`)

424 functions are counted (list and support read from main, RE-011-i3917-bridge-identity-closure). 250 have a compiled function in the captured builds,
248 of them with an equal unwind record. **36 of the 250 are compiled for another type or text than #115 has** (section 3); no field of these counts.

Every operand is judged by itself, down to the last callee below it (`judge.py`). A memo keeps the result of each callee, so two operands that call the same
function both show what differs below. No callee is left out: the capture is followed to its end. Of the 5,204 fields whose support was only the type read from #115:

| | Fields |
|---|---:|
| **the compiled operand means the same**: equal text or data, equal Location, or a callee of equal code, and nothing below it is of another type or text | **1,207** |
| of these, equal in everything below | 397 |
| of these, no difference found, but of something below only the name is known (a system library) | 34 |
| of these, another function body or another line somewhere below (243 of them within five calls; 532 differ only in the panic handler of std, whose backtrace code is compiled differently here) | 776 |
| **still only the type** | **3,997** |
| the window is not compiled here | 3,555 |
| another function body | 326 |
| same file, line and column, but another folder | 50 |
| only the name is known | 30 |
| equal code, but below it another type, text or constant | 16 |
| equal, but the window is compiled for another type or text | 11 |
| another path or line, another type, or another text | 9 |

All 1,207 come from builds without extra LLVM flags and with unedited libraries (`builds.tsv`).

**These numbers replace the first ones of this packet** (1,273 fields; 1,116 "equal everywhere below"). The first count followed a callee only for the first
operand that reached it, cut the capture off after five calls without saying so (530 fields), and took equal code for the same type.

## 3. Compiled for another type or text than #115 has

`types.tsv` gives the type that #115 shows for 77 functions of the vote trackers, with the ground: sizes of the rows that are freed, key texts, iterators. A compiled
function whose symbol names another type is refused there, equal code or not. All 250 pairs of declared type and compiled symbol were also read by eye.

| Functions | #115 | Compiled here |
|---|---|---|
| 0x25eb4b0 0x44dca10 0x53d6350 | "tuple struct BridgeEpoch" | "struct variant Action::A" |
| 0x25eb4d0 0x44dc930 0x53d5890 | "tuple struct BridgeValidator" | "enum UnvalidatedTemplateRole" |
| 0x292c850 0x44dbfd0 0x5b09230 | "enum EventType" | "struct LogData" |
| 0x292ce10 0x44dcc90 0x5b09290 | "struct UserAndNonce" | "struct RawRateCurve" |
| 0x292d4d0 0x44dc2d0 0x5b09250 | "struct UserAndUsd" | "tuple struct Hash" |
| 0x292d8d0 0x44dc6d0 0x5b09090 | "enum UsdcRouting" | "field identifier" |
| 0x292d990 0x44dca70 0x5b09450 | "struct DepositVoteStats" | "struct OrderBuilderInfo" |
| 0x1e0da40 | "struct variant UsdcRouting::PreferCctp" | "struct variant SetUsdcRouting::PreferCctp" |
| 0x301b5a0 0x34a6790 0x36d5a80 0x3cfff90 0x301f8b0 0x34a76d0 0x3d8bc80 0x4532890 0x36d85a0 0x3d57190 0x3d02a90 0x4532de0 | `withdrawal_signatures`: votes with a signature | `deposit_votes` |
| 0x2decb90 0x4df1300 | `deposit_votes`: votes without a value | `withdrawal_signatures` |

This says what the evidence of this packet is worth, not what the registry holds. The bodies in the registry come from other builds:

- 18 of the 21 text functions were compiled with the text of #115. 0x292d8d0 0x44dc6d0 0x5b09090 were compiled with sixteen letters x
  (RE-001-node115-first-party-debug-wave1-census): **a stand-in**, open.
- 0x301b5a0 0x34a6790 0x36d5a80 0x3cfff90 0x301f8b0 0x34a76d0 0x3d8bc80 0x4532890 0x36d85a0 0x3d57190 0x4532de0 come from RE-011-node115-bridge-identity-batch-20, 21 and 23, whose types
  are those of #115 (an address and an amount, votes with nine words). The declared type is right. A plain harness gives 115 bytes for it instead of 204, because there
  the release of the tree stays a call; those packets mark it `inline(never)` in a wrapper of their own to get the partition of #115.
- 0x2decb90 0x4df1300 0x53d9300 0x3d02a90 (RE-011-i3917-bridge-fde-wave2), 0x4c2cf60 (wave 8), 0x4531830 with its copies 0x301df60 0x34a72c0 0x36d7220 0x3d56e10 0x3d8aeb0, and
  0x38f6030 (wave 7) were compiled for **records made for their size**, not for the bridge's types. Open.

In 8 further functions a callee's callee has another text; the 16 fields do not count: 0x1ea8d00 0x1ecde20 0x1f92800 0x20bf7f0 0x2116bd0 0x3a0dc30 0x3a7e920 0x57206a0 read hashes
with a stand-in for impl-serde ("containing {} bytes" where #115 has "containing {}" and the unit in the length, 0x2eabed0). Open.

## Read from #115 and inferred

- Every one of the 139 relocation fields of the replaced bodies is read from #115. `rows.json` states for each what the compiled operand is: 87 equal, 24 other function body, 22 name only, 6 same file, line and column, other folder.
- Names of types and fields are ours. #115 gives the key texts, the sizes, the order of the comparison and the freed blocks, not the names.
- The types in `harness/` are project-authored; the libraries are the vendored copies of this repository, unedited.
- The other captures come from harnesses of packets on main, built again here; `builds.tsv` names packet, options and kind. Some of these harnesses have
  their own `inline(never)` marks and serde_json 1.0.154, whose Locations #115 contradicts; such operands are counted as not equal.
- "equal" for a callee means equal code outside its fields. It does not mean that everything below it is equal; column and count say where it is not.
- Owner doubts, not acted on: 0x517feb0 0x51b4620 and, by their type, 0x367db10 0x367f830 (signatures over a block hash) and 0x3681470 (epoch vote).
- No gate, owner or component record is changed. This is no claim of source or binary equivalence.

## Files and commands

- `build.sh OUT drops|writers|json UNITS`, `link.sh`, `harness/`: the builds of this packet.
- `capture.py`, `judge.py`, `instances.py`: capture the objects, compare one operand, and the commands below.
- `types.tsv`: the types of the tracker functions in #115 and the symbols that contradict them.
- `graph.json.xz`: the compiled functions kept, with their operands.

```
python3 instances.py --check       # recomputes all four tables from graph.json.xz and #115
python3 instances.py --self-test   # moved operand, old body, changed instruction, changed callee; two operands with one
                                   # differing callee, callee of equal code for another type; prints how often each control ran
```
