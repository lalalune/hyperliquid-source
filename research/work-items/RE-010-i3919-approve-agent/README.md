# RE-010 #3919 · Exchange approve_agent 0x560b9f0 and 0x560c770

- Component ID: exchange (issue #3919).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `b309127586`. Static ELF reads and offline rustc 1.95.0 builds only; the node was not executed.
- Claim status: two complete FDEs are relocation-qualified (all non-relocation bytes equal). Names and value types are inferences.
- Scope: the two function bodies and their LSDA call-site rows. Callee bodies, CIE/CFI and the error enum's real variants are not compared.

## Evidence

ELF VAs, exclusive ends. The callers are the router copies of
[RE-010-node115-approve-agent-entry](../RE-010-node115-approve-agent-entry/README.md).

| Copy | FDE | Caller | Raw equal | Non-relocation equal |
|---|---|---|---:|---:|
| recording | 0x560b9f0..0x560c76b | 0x532ef40 | 3,335/3,451 | 3,315/3,315 |
| timed | 0x560c770..0x560d4eb | 0x532f3a0 | 3,335/3,451 | 3,315/3,315 |

The two copies differ in 26 bytes outside relocations, all of them state displacements: every field after the spot table is
0xb70 higher in the recording copy (dexes at +0x1330 instead of +0x7c0). The model has one generic state with a block of
0 or 0xb70 bytes there.

Order of the decoded steps (register arguments: reply, state, user, agent, `Option<String>` name, `Option<NaiveDateTime>` until):

1. A non-zero agent that is a user of any dex account table (stride 0x510, table at +0x60) or of the spot table (+0x3f0)
   returns error word 0x55.
2. `until` before now + 6 s or after now + 15,552,000 s (180 days) returns 0x58. `now` is the time at state +0x60. The
   additions are the chrono 0.4.38 `checked_add_signed` of the entry handler, saturated to `NaiveDateTime::MAX`.
3. A user in the pending map (tracker +0x120) returns 0x173.
4. No name: 0x3be8990 ([RE-001-agent-approve-3be8990](../RE-001-agent-approve-3be8990/README.md)). A name with the zero
   agent: 0x3be79a0 (erase). Any other name: 0x3be7200 with an extra count.
5. The extra count is 10 if the user is in the `BTreeSet<Address>` at offset 0 of `chain_config` (0x46f3fc0). Otherwise the
   volume of the user and of its sub-accounts is folded (0x5ab80d0 / 0x5ab7f60, sub-account rows of 0x40 bytes with the
   address at +0x18). Below 10,000,000 the count is 0, else 10 + min(volume / 10,000,000,000, 70).
6. On success the open vaults the user leads (name and address, 0x5b743c0) are collected and dropped again. What the source
   does with them is not visible: no use of the values is left in the body.

## Implementation and comparison

[probe/](probe/) is an MIT Cargo workspace: `base` (seconds conversion, jemalloc as the global allocator), `support`
(`add_seconds`, as in RE-010-node115-approve-agent-entry) and `ag`, the model. rustc 1.95.0, opt-level 3, overflow checks, thin
LTO, 16 codegen units, chrono 0.4.38, indexmap 2.7.1 and hashbrown 0.15.2 from the repository's vendored copies.

What decided the shape (bounded results of local variants, not recovered source):

- The tracker methods take the user by reference and copy it last; copying it first moves three stack copies.
- The sub-account lookup copies the user in a wrapper of `IndexMap::get`, so the copy is dead before the iterator is built.
- `volume < 10_000_000` is the first arm; the other order moves the two count blocks.
- The vault list is a `filter_map` over the small/large map iterator. `filter().map()` cannot continue on an empty name slot
  as 0x5b743c0 does.
- The name's drop test in the unwind tail (`cmp; setne; test; je; test; je`) needs `Vec<u8>`'s drop in the same codegen unit as
  this function and `RawVec<u8>`'s in another one. `String`'s drop glue is then
  inlined before ThinLTO; the alias-scope marker this leaves between the two tests is the likely reason (inferred from the LLVM
  pass dumps, not proven) that they are not folded together. With 16 units for a crate this small they fold (3,449 B, same
  instructions elsewhere). The crate is therefore built with 6 units, and four filler modules
  (plain array arithmetic, not from the node) set the unit sizes so that rustc merges the two. This is a statement about the
  partition only. The node's crate and its unit count are not known.

[bodies.bin](bodies.bin) holds the two unplaced compiler bodies (offsets 0 and 3,451). [records.json](records.json) binds each of the
34 relocation fields per copy: calls through RELATIVE GOT slots to FDE starts, `memcmp` and `_Unwind_Resume` by dynamic symbol,
constants (6.0, 15552000.0, `NaiveDateTime::MAX`) by content, and direct calls to FDE starts. The two address-hash monomorphs of
the rebuild are one address (0x4717440) in the node. All eight LSDA call-site rows are equal in both copies.

Controls: flipping the low bit of any non-relocation byte is rejected (3,315 per copy). The recording body against the timed FDE
fails in 26 bytes. Testing the two time bounds in the other order builds to 3,451 B with 8 differing bytes.

## Reproduce

```bash
p=research/work-items/RE-010-i3919-approve-agent
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"            # committed bodies vs #115
python3 -B "$p/verify.py" --build    # two offline rebuilds + negative control (needs cargo +1.95.0, ~3 min)
python3 tools/run_tests.py --only tests/test_exchange_approve_agent_115.py
python3 -B tools/byte_window_overlaps.py
```

[offline.log](offline.log) has the output and tool versions.

## Results and limitations

Two new windows in the exchange component, 6,902 B, 6,670 raw-equal, 272 relocation bytes, all non-relocation bytes equal.
Not matched here: 0x5b743c0 (the vault list, 1,168 B; the model's is 1,723 B because it inlines the B-tree step in the loop),
0x4ef4150 (pending lookup), 0x3be7200 (named-agent approval) and the third copy 0x2c75620 (3,419 B), which has the timed state
layout but constant-folded durations. No gate change.
