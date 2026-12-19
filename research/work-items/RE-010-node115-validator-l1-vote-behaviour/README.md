# RE-010 #3924 · validator_l1_vote entry 0x285c300 (arm 21): behaviour on boundary vectors and the arm-21 model

- Component ID: action-dispatch (issue #3924, arm 21 `validator_l1_vote`: the `Inner` dispatch method that the
  router arm 0x2c13570 calls at 0x2c13877; also called from 0x2bdc48d in 0x2bdbaa0).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `75912fff21`. Static ELF reads and the offline interpreter `tools/x86_115.py`
  only; the node was not executed.
- Claim status: extents, offsets, constants, jump tables, call contracts and the 62-row table are observations from
  the bytes (interpreted). The variant letters D, Q, C, P, G, O, E and their payload types come from the
  `ValidatorL1VoteAction` decoder (`src/node115-alt-trading-action-deserialize/src/vote_global.rs`) and
  [RE-010-i3912-validator-l1-vote-serializers](../RE-010-i3912-validator-l1-vote-serializers/README.md); matching
  them to the switch indices is an inference from variant order (niche index = variant index).
- Scope included: the central body 0x285c300..0x285c72f and its timed/recording copies 0x50a4f80..0x50a53af and
  0x50a53b0..0x50a57df (1,071 B each), and the token name check 0x4308890..0x4308aaf (543 B), which runs as #115
  code. Excluded: the vote handler 0x2bef7b0 (1,643 B; timed 0x54cbc70, recording 0x54cc2e0) and the
  OutcomeDeployOperation conversion 0x2938c20 (3,984 B; copies 0x510e650), both stubbed by contract; byte
  identity. No byte window is claimed.
- Prior work: [RE-010-node115-validator-l1-vote-entry](../RE-010-node115-validator-l1-vote-entry/README.md)
  rebuilt the three bodies to 1,053 of 1,071 B outside relocations and lists their semantics as read from the
  disassembly. It does not run them, excludes the token check 0x4308890, and leaves `src/action-dispatch`
  unchanged. This packet runs all three copies, executes the token check, and fixes the model. None of the three
  bodies, the token check or the handler has a registered byte window (only 0x2938c20 does, under action-wire).
  `src/action-dispatch` forwarded arm 21 with no entry checks at all; that gap is resolved here.

## Reproduce

```bash
p=research/work-items/RE-010-node115-validator-l1-vote-behaviour
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"                    # re-derives cases.tsv from #115 on all three copies, 8 controls (~2 s)
(cd src/action-dispatch && CARGO_TARGET_DIR=../../work/target-ad \
  cargo test --offline --test validator_l1_vote_entry_115)
```

Python 3.12.3 (standard library), rustc/cargo 1.95.0. [offline.log](offline.log) has the output.

## Evidence

The FDEs are exact. Each copy has 239 instructions. The three are the same sequence once call targets and rip
displacements are masked; `verify.py` checks every instruction. Direct calls: conversion 0x2938c20 and handler
0x2bef7b0 (central); 0x510e650 with 0x54cbc70 (timed) or 0x54cc2e0 (recording). Indirect slots, the same in every
copy: 0x64e4e58→0x4308890 (token name check), allocator 0x64df480→0x6355830 and allocation error
0x64df498→0x141e264 (both R_X86_64_RELATIVE), and memcpy 0x64df508 (an import). The token check has one call of
its own, the panic slot 0x64df520→0x1681da0. `verify.py` checks 15 witness instructions.

Arguments: rdi is the reply, rsi the vote (action +8, matching `ArgShape::TagPointerPlus8` of router arm 21), rdx
the user and rcx the exchange state.

1. 0x285c314..0x285c346: switch on the first word. `rbp = 0x7ffffffffffffff3`; a word above 0x800000000000000c
   gives index `word − 0x800000000000000d`, any other word gives 5. So variant 5 (O, OutcomeDeployOperation) is
   the dataful variant and D, Q, C, P, G, E carry 0x800000000000000d + their index. There are two jump tables of
   seven 32-bit entries (central 0x5f7a1c and 0x5f7a38; timed 0x919ce8/0x919d04; recording 0x919d20/0x919d3c).
   Their targets are equal relative to each start:
   - first table: D +0x70, Q +0x48, C +0x8a, P +0x103, G +0x70, O +0x48, E +0x48;
   - second table (at +0x48, which the D/G length check also jumps to): D +0x18a, Q +0x58, G +0x13c, O +0x11e,
     E +0x58. The C and P cells (+0xb5, +0x133) are not reached through it.
2. D and G (0x285c370) and P (0x285c403) check the text length at vote +0x18. Above 100 bytes the reply is error
   0x158 holding the pointer vote +8. Lengths 21..=100 give 0x155 holding the pointer vote +0. Up to 20 bytes the
   text is cloned exactly: capacity = length, and an empty text gets the dangling pointer 1 with no allocation.
   P and G keep the flag byte at +0x20.
3. C (0x285c38a) first calls the token name check on the text. The check accepts one to six bytes, all A..=Z,
   except that the last byte may also be a digit when there are at least two. Otherwise it returns 0xfb, and the
   entry copies 0x70 bytes of the check's result. Only the u16 code is written, so the rest of the error is
   unwritten stack. Lengths above 6 are rejected by this check, not by the 20/100 limits, which C does not have.
   A valid name is cloned and the 20-byte address at +0x20 is copied.
4. Q and E: the 0xb0-byte vote is copied verbatim (memcpy). O: 0x2938c20(out, vote) converts it. The entry has no
   failure exit after the conversion.
5. 0x285c689: the handler gets (result, state, user, &converted vote), and the converted vote keeps the input
   tag. A 0x1a2 result gives reply tag 0xa with the handler's byte at +2. Any other result gives tag 0xf with the
   0x70-byte error copied. The entry frees nothing: the clone is passed on by value.

[cases.tsv](cases.tsv) lists 62 scenarios on each of the three copies, and the copies give the same table:

- D, P and G at lengths 0, 1, 20, 21, 99, 100, 101 and 1,000, plus flag 0 for P and G;
- 26 C names: empty, A, Z, @, [, a, 1, AB, A1, A9, A:, A/, 1A, a1, AB1, A1B, AB12, ABCDE9, ABCDEF, ABCDEFG,
  ABCDEF1, HYPE, PURR, UBTC and two UTF-8 names;
- Q, E, O by its niche word, and O by the dataful words 0, 0x8000000000000000 and 0x800000000000000c;
- a handler error (0x2c) for D, C, Q and O.

There are 8 corruption controls on the central copy, and each must change the table:

| Control | Rows changed |
| --- | --- |
| Dataful bound 0x19 → 0x1a (D's tag read as O) | 9 |
| D/G limit 101 → 102 | 2 |
| D/G limit 21 → 22 | 2 |
| P limit 100 → 101 | 1 |
| P limit 20 → 21 | 1 |
| Token check success word 0x1a2 → 0x1a3 | 12 |
| C passed on with Q's tag | 12 |
| Error reply tag 0xf → 0xe | 34 |

## Implementation and comparison

Divergence found and fixed. `src/action-dispatch` sent arm 21 to its continuation with no checks, so a D, P or G
text of 21 or more bytes and an invalid C token name were passed on where #115 rejects them. The new
`src/action-dispatch/src/l1_vote.rs` (MIT) models the entry: `variant` (the switch), `token_name_valid`
(0x4308890) and `check_entry` (0x158 above 100 bytes, then 0x155 above 20 for D/P/G; 0xfb for C). Selection arm 21
in `selection.rs` calls it before forwarding the unchanged borrowed vote. The vote handler 0x2bef7b0 is still not
modelled.

`src/action-dispatch/tests/validator_l1_vote_entry_115.rs` (MIT) reads cases.tsv and runs each row through
`Admission::handle` as arm 21. It checks the variant for the row's word and the token rule on the C rows. Rows the
entry rejects must give the same `Rejected` code. Rows that reach the handler, including the four handler-error
rows, must be forwarded with the vote at action +8. A second test pins token-name edges (Z9, ZZ9, Z99, ABCDE0, AbC).
Both tests pass, and the full `action-dispatch` suite passes (45 test binaries).

Model controls, each applied alone and then reverted, each fail the test:

| Control | First failing row |
| --- | --- |
| No arm-21 check (the previous model) | D_len21: forwarded instead of 0x155 |
| Text limit 21 | D_len21: forwarded instead of 0x155 |
| Long-text limit 101 | D_len101: 0x155 instead of 0x158 |
| Digits allowed anywhere in a token name | Z99 accepted; AB12 row |

## Results and limitations

The table has 62 scenarios on three copies. All 8 binary controls and all 4 model controls are detected. One model
divergence was fixed. There is no gate change and no new byte-window credit.

Open items:

- The vote handler 0x2bef7b0 (and its copies) is not interpreted; the next step is to run it on these converted
  votes.
- The OutcomeDeployOperation conversion 0x2938c20 is stubbed. The entry has no failure exit after it, but whether
  it can panic is not established.
- The error payload words (vote +8 for 0x158, vote +0 for 0x155) are recorded in cases.tsv. `DispatchError` keeps
  only the code, so they are not modelled.
