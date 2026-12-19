# RE-010 #3924: How close does an independent source come to the three #115 validator_l1_vote entries?

- Component ID: `action-dispatch` (issue #3924, task RE-010). Remaining-work item
  "small handlers that have three copies of one size": validator_l1_vote
  `0x285c300` / `0x50a4f80` / `0x50a53b0` (1,071 B each).
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `94c21dc5ae`. Build: rustc 1.95.0, the locked
  `RE-010-node115-action-dispatch-logic-byte-matches/harness` jemalloc rlib, opt-level 3,
  16 CGUs, thin LTO, overflow checks (the flags of `RE-010-node115-deposit-vote-entry`).
- Claim status: observation for every target fact below; inference for the source form in
  [l1vote.rs](l1vote.rs); unresolved for the last 18 bytes (one stack slot).
  **Not an identity match. No window is registered and no gate is requested.**
- Scope included: the three handler FDEs. Excluded: the callees (token check `0x4308890`,
  outcome clone, path-specific vote function, jemalloc, memcpy), the jump-table data
  (compared by entry offsets only), CIE and CFA.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and the harness dependencies
available offline. The node is read as bytes and never executed. About 1 minute.

```sh
p=research/work-items/RE-010-node115-validator-l1-vote-entry
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff "$p/verify.log" -
```

`verify.py` exits non-zero if any target observation, the probe build (built twice), the
residual or a control changes.

## Evidence (target, all three copies)

| Path | Handler FDE | Outcome clone | Vote function | Tables |
|---|---|---|---|---|
| Central | 0x285c300..0x285c72f | 0x2938c20 | 0x2bef7b0 | 0x5f7a1c 0x5f7a38 |
| Timed | 0x50a4f80..0x50a53af | 0x510e650 | 0x54cbc70 | 0x919ce8 0x919d04 |
| Recording | 0x50a53b0..0x50a57df | 0x510e650 | 0x54cc2e0 | 0x919d20 0x919d3c |

Each copy has exactly two callers, one per dispatch route (both are the arm for
outer tag 0x9b, index 21 of a rel32 table indexed by `[action] - 0x86`, 0x14 below
0x86):

| Path | Direct route: dispatcher, table entry, call site | Wrapper route: dispatcher, table entry, wrapper, guards, call site |
|---|---|---|
| Central | 0x2bdbaa0, 0x60a360[21] = 0x2bdc46a, 0x2bdc48d | 0x2bda7c0, 0x609f00[21] = 0x2bdadf8, 0x2c13570, 0x2c202b0 and 0x2c206b0, 0x2c13877 |
| Timed | 0x55f99b0, 0x927b08[21] = 0x55fa366, 0x55fa389 | 0x54a3a00, 0x92688c[21] = 0x54a4038, 0x5538080, 0x5551140 and 0x5551540, 0x5538697 |
| Recording | 0x55faa80, 0x927c78[21] = 0x55fb436, 0x55fb459 | 0x54a2f90, 0x92671c[21] = 0x54a35c8, 0x55309b0, 0x5551140 and 0x5551920, 0x5530fc7 |

- Caller set: `verify.py` scans every byte offset of `.text` for a rel32 or RIP-relative
  disp32 (followed by 0, 1, 2 or 4 immediate bytes) that reaches the handler, keeps the
  sites that a linear decode of their FDE confirms, and scans `.rela.dyn` for RELATIVE
  slots holding the handler. It requires exactly the two call sites above and no slot.
  The same scan finds exactly one caller for each wrapper, the wrapper-route arm.
- Direct route: the arm passes `rdi` = `rsp+0x70`, `rsi` = action payload (`r12+8`),
  `rdx` = a 20-byte copy of the user at `[rsp]`, `rcx` = `r15`, and calls the handler.
- Wrapper route: the arm calls the wrapper with the payload (`r15+8`) last. The wrapper
  calls the two guard functions in turn and calls the handler only when each leaves the
  result word 0x1a2 (`cmp word ptr [rsp+K], 0x1a2; jne`). It also runs 20-byte memcmp
  searches before them; `verify.py` does not check those.
- 239 instructions, no LSDA or personality. Arguments: `rdi` reply, `rsi` action, `rdx`
  user, `rcx` state. The state is only passed on, so the copies differ only in rel32 and
  disp32 fields.
- The action is 0xb0 bytes. A first word above 0x800000000000000c selects variant
  `word - 0x800000000000000d`; any other value selects variant 5, whose payload starts at
  +0. Both jump tables have 7 entries (offsets from the handler start):
  validation `[0x70, 0x48, 0x8a, 0x103, 0x70, 0x48, 0x48]`, copy
  `[0x18a, 0x58, 0xb5, 0x133, 0x13c, 0x11e, 0x58]`.
- Validation: variants 0 and 4 share one check at +0x70 (`cmp 0x65; jae`, `cmp 0x15; jae`),
  variant 3 has its own at +0x103 (`cmp 0x64; jbe`, `cmp 0x14; jbe`). A string longer than
  100 bytes gives error tag 0x158 carrying the address of the string (action+8); longer than
  20 gives 0x155. Variant 2 calls GOT slot 0x64e4e58 (0x4308890) on action+8 and continues
  only on 0x1a2, otherwise copies the 112-byte error. Variants 1, 5 and 6 are not checked.
- Copy: strings at +8 are copied through GOT 0x64df480 (0x6355830, one argument) and the
  memcpy import slot 0x64df508; length 0 uses pointer 1; a null allocation calls 0x141e264
  (GOT 0x64df498) with (1, length). Variant 2 also copies 20 bytes from +0x20, variants 3
  and 4 one byte from +0x20. Variants 1 and 6 copy all 0xb0 bytes; variant 5 calls the
  outcome clone with the new value as its result. The copy is passed by address to the vote
  function with the state and the user.
- Reply: a result word 0x1a2 stores byte 0xa and the result byte at +2 into reply +1;
  otherwise byte 0xf and the error at reply +0x10. Validation errors take the same form.

## Implementation and comparison

[l1vote.rs](l1vote.rs) is MIT and independently written. Variant names follow
`src/node115-alt-trading-action-deserialize` (`ValidatorL1VoteAction`); field and error
names are chosen here. String copies use the `text::copy` form of
`RE-010-node115-selection-collectors`. The outcome clone and the vote function are
`#[inline(never)]` stand-ins; the token check is an external declaration.

| Copy | Equal outside fields | Fields (PLT32 2, GOTPCREL 11, PC32 2) | Residual |
|---|---:|---:|---:|
| Central | 1,053 / 1,071 | 15 | 18 B |
| Timed | 1,053 / 1,071 | 15 | 18 B |
| Recording | 1,053 / 1,071 | 15 | 18 B |

All 18 residual bytes lie in the 12 instructions that address one stack slot: #115 has a
0x148-byte frame and the vote result at `[rsp+0xd0]`, the probe a 0x1a8-byte frame and the
result at `[rsp+0x130]` (every displacement 0x60 larger). Instruction count, block order,
registers, both tables and all other operands are equal.

Source forms tried, by bytes differing outside fields (central): derived `Clone` with
`String::clone` (not inlined, 578); `validate` returning each check's result directly
(838); a `name()?` helper (926 to 946); one arm for D, P and G (bit tests, 940); checks
written inline in `validate` with `>` (22); with D/G in `<=` form (18, this source).
From that source: an explicit `match` or `if let` on the validation result, a closure for
the validation only, `#[inline]` or a free `validate`, `validate` in its own module and a
same-lifetime vote error all stay at 18. A closure around validation and the vote call
gives 575, a separate `let vote` 893, `and_then` 481, a `match` on the vote result 145,
the checks inlined into the handler 661, and a `?`-free token check 690 to 803.

Cause of the residual, from `-Cllvm-args=-print-before=codegenprepare` with value names:
the validation result `_4` is split by SROA into `%_4.sroa.11` (6 B) and `%_4.sroa.13`
(96 B), and neither has lifetime markers, already in the pre-link IR. StackColoring
therefore cannot give `%_4.sroa.13` the slot of the vote result `%_8` (112 B), which #115
evidently does. Unresolved: which source form keeps those markers. The most likely culprit
is MemCpyOpt's stack-move merge of `_4` with the full 112-byte error copy, which drops
the lifetime markers of both allocas.

Controls (in `verify.py`): writing the D/G checks in `>` form adds exactly bytes
0x77, 0x79, 0x81 and 0x83 to the residual; flipping any of 4 target bytes outside the
fields changes the residual; the probe is built twice with equal bytes and fields.

## Results and limitations

- Observed: extents, the complete caller set (two dispatch routes per copy), callees,
  GOT targets, both jump tables, the validation limits and error tags, and the copy and
  reply forms of all three copies. The first version of this packet listed only the
  wrapper route; the direct tag-0x9b arms were added after review of `b8958826ad`.
- 1,053/1,071 bytes equal outside relocation fields in each copy; 0 of 3 windows match.
  Nothing is registered, `research/byte-windows*` is unchanged, and no gate is requested.
- Next question: which source shape keeps lifetime markers on the validation result
  (for example a validation error type that is not copied whole, or a different `?`
  chain), so that its 96-byte slice shares `[rsp+0xd0]` with the vote result?
