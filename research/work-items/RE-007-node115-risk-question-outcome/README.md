# RE-007: node #115 question outcome check 0x3c0a5b0 (relocation-qualified)

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target: Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Window: complete `.eh_frame` FDE `0x3c0a5b0..0x3c0a782` (466 B, no LSDA),
  newly registered (no registry window overlapped it before this packet).
- Crate: `src/node115-risk-question-outcome` (MIT, `#![forbid(unsafe_code)]`), against the
  unmodified indexmap 2.10.0 vendor copies in `src/node115-risk-spot-hold-release/vendor`.
- Claim status: relocation-qualified (466 B, 435 raw-equal, 9 relocation
  fields, 0 non-relocation differences); CFI rows equal the target FDE
  (`cfi.sh | cfi_compare.py`). Names and types are inferences. No gate changes.

## Observations (binary)

`0x3c0a5b0(out, self, question, outcome, ctx)`, result tag u16 at `out+0`:

1. Looks `question` up in the map at `self+0xd8` (bucket `0x78`, key `+0x70`,
   core get_index_of `0x3ed2b10`); missing gives tag `0x193` with byte 8 at `+2`.
2. Value word `+0x48 > 99` gives tag `0x191` with the `&str`
   "too many outcomes for question" (`0x7bb453`, 30 B) at `+0x8/+0x10`.
3. Looks value word `+0x30` up in the rows map at `self+0x90` (core `0x3ed2280`);
   missing gives `0x193`/8.
4. Calls `0x46dfab0(row, ctx)`, which returns two `Result<u64, u8>` (one per row
   side `+0x18`/`+0x38`); either error or unequal values give `0x193`/8.
5. A value different from `outcome` gives `0x191` with
   "outcome not compatible with question" (`0x7bb42f`, 36 B); otherwise tag
   `0x1a2` (the Ok niche of the error enum of `../RE-007-node115-risk-indexmap-lookups`)
   with the question pointer at `+0x8`.
6. Reached only through GOT `0x64e7e40`, from 3 call sites (`callers.py`,
   output in `offline.log`).
7. The same crate also builds `side_slots`, whose normalized instructions equal
   the already registered `0x46dfab0` (assets lane; not re-registered or
   credited here; diff output in `offline.log`).

## Inferences

- Source shape: by-value inlined lookup helpers (one shared stack slot for
  the question key, row key and the pair buffer) and `match (a.ok(), b.ok())`
  with a guard for step 4; the strings name the `self+0xd8` values questions
  and the second check outcomes. The name `RiskError` and the meaning of code
  8 are guesses.

## Negative results

- Step 4 written as `match (a, b) { (Ok(a), Ok(b)) if a == b => .. }`, as a
  `let (Ok(a), Ok(b)) = .. else` or as nested matches: right size, the two tag
  tests use `cmp 1` where the target uses `test 1` (`offline.log`, variant sweep).
- `0x3c049a0` (86 B, also calls `0x46dfab0`) is NOT matched and NOT registered:
  `same_slot` with `as_ref()?` and `From<&Code>` gives the right size and the
  target pointer select for the error byte, but the two tag tests compare with 0
  where the target compares with 1 (4 differing instruction lines); 26 source
  shapes are recorded in `offline.log`.

## Reproduce

```
python3 research/work-items/RE-007-node115-risk-question-outcome/verify.py --rebuild --report
sh research/work-items/RE-007-node115-risk-question-outcome/cfi.sh | python3 research/work-items/RE-007-node115-risk-question-outcome/cfi_compare.py
python3 research/work-items/RE-007-node115-risk-question-outcome/callers.py 0x3c0a5b0
cargo +1.95.0 test --manifest-path src/node115-risk-question-outcome/Cargo.toml --offline --locked
python3 research/work-items/RE-007-node115-risk-question-outcome/register.py
```
`callers.py` needs `work/index/node-115-fde.tsv` from `make fde-index`.
Nothing here runs the captured node.

## Attribution correction (2026-12-17)

This window was first registered under risk on placement alone. callers.py (offline.log) shows that 0x3c0a5b0 has no
direct callers. One RELATIVE pointer (GOT slot 0x64e7e40) is used by 3 indirect calls in the outcome/question deploy
handlers 0x2c607e0, 0x55dcf10 and 0x55dd690. Those are the handlers that also call the outcome deploy checks
0x3c0a180 (RE-010-node115-exchange-outcome-deploy-limit) and 0x3c0a360. Outcome deployment is exchange scope, so the
window and crate now belong to the exchange component. Bytes, relocations and the window id are unchanged.
