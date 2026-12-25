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

- 13 rows: **confirmed.** The new body equals #115 at an operand where the old body, compiled as well, does not.
- 5 rows: **read from #115 only.** 0x29209a0 0x367db10 0x367f830 0x3681470 0x44d4250. The body equals #115 outside its fields, but the compiled callee through
  which the two instances differ has another body than the one in #115, so the compiled code does not confirm the type. What #115 shows: the text
  "struct variant UsdcRouting::PreferCctp" below 0x29209a0 and 0x44d4250; the writer of vote rows of 104 and 96 bytes (0x367a450) below 0x367db10 and 0x367f830, and
  of 20 bytes (0x367a0f0) below 0x3681470. The body alone would fit both instances.

`instances.json` says how each of the 30 witnesses of `decisions.tsv` was reached.

**Right type: 51 rows.** No body was changed. This is not one kind of evidence:

- 16 rows: #115 has no operand that tells the two places apart. The body fits both; nothing in #115 can decide more. 0x24b7480 0x24c4190 0x24c8690 0x2920830 0x2decb90 0x301b5a0 0x301cac0 0x301df60 0x301f8b0 0x34a6790 0x34a72c0 0x36d7220 0x3cfb7c0 0x3d56e10 0x3d8aeb0 0x3f312a0
- 32 rows have a compiled function here with an equal unwind record in which no callee that differs between the two places is missing.
- 14 rows have a compiled function, but at least one callee that differs between the two places is not compiled equal (column `not compiled equal`): 0x239d0b0 0x25d5db0 0x293dae0 0x2dce370 0x4469d40 0x44d2d90 0x44d40e0 0x44d4580 0x44d50e0 0x44d5790 0x44f9bd0 0x559e320 0x5afc290 0x5b6aa70
- 5 rows have no compiled function here. Their type is **inferred** from texts and callees in #115, which is consistent and not proven: 0x238d3e0 0x2390ab0 0x5135b30 0x513cba0 0x536a740

## 2. Fields that had only their type (`instances.json`)

424 functions are counted (list and support read from main, RE-011-i3917-bridge-identity-closure). 249 have a compiled function in the captured builds,
247 of them with an equal unwind record. For the fields whose support was only the type read from #115:

- 1,273 now have a compiled operand that means the same: equal text or data, equal Location, or a callee of equal code;
  all of these come from builds without extra LLVM flags and with unedited libraries (`builds.tsv`);
  1,116 of them also agree in everything the capture has below them (up to five calls deep).
- 3,946 still have only the type: 2 differs, 30 name only, 302 other function body, 5 other path or line, 50 same file, line and column, other folder, 3,557 window not compiled here.

## Read from #115 and inferred

- Every one of the 139 relocation fields of the replaced bodies is read from #115. `rows.json` states for each what the compiled operand is: 87 equal, 24 other function body, 22 name only, 6 same file, line and column, other folder.
- Names of types and fields are ours. #115 gives the key texts, the sizes, the order of the comparison and the freed blocks, not the names.
- The types in `harness/` are project-authored; the libraries are the vendored copies of this repository, unedited.
- The other captures come from harnesses of packets on main, built again here; `builds.tsv` names packet, options and kind. Some of these harnesses have
  their own `inline(never)` marks and serde_json 1.0.154, whose Locations #115 contradicts; such operands are counted as not equal.
- For some windows the only compiled function belongs to another type with the same code (class `differs`, for example "tuple struct BridgeEpoch"); no row was changed there.
- "equal" for a callee means equal code outside its fields. It does not mean that everything below it is equal; column and count say where it is not.
- Owner doubts, not acted on: 0x517feb0 0x51b4620 and, by their type, 0x367db10 0x367f830 (signatures over a block hash) and 0x3681470 (epoch vote).
- No gate, owner or component record is changed. This is no claim of source or binary equivalence.

## Files and commands

- `build.sh OUT drops|writers|json UNITS`, `link.sh`, `harness/`: the builds of this packet.
- `capture.py`, `judge.py`, `instances.py`: capture the objects, compare one operand, and the commands below.
- `graph.json.xz`: the compiled functions kept, with their operands.

```
python3 instances.py --check       # recomputes all four tables from graph.json.xz and #115
python3 instances.py --self-test   # moved operand, old body, changed instruction, changed callee; prints how often each control ran
```
