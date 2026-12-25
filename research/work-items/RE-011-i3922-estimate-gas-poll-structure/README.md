# RE-011 #3922: structure of the eth_estimateGas handler poll 0x2a225c0 (partial, narrows)

- Component ID: `evm-rpc` (issue #3922; part list evm-rpc-p01)
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Function: `0x2a225c0..0x2a2334f` (3,471 B, FDE-bounded), the poll of the
  `async_trait` future returned by `estimate_gas(&self, TransactionRequest, Option<BlockId>,
  Option<StateOverride>) -> RpcResult<U256>`.
- Claim status: **partial, narrows**. No byte window is registered and no gate changes. The model
  is independently written MIT code. It contains no Hyperliquid, reth or alloy source.

## Reproduce

`CARGO_TARGET_DIR=$TMPDIR/egt python3 compare.py` (rustc 1.95.0, offline registry). The script
counts direct calls in the #115 `.text`, builds four variants and a codegen-unit sweep of `harness/` and compares the
normalized instruction stream (branch targets and RIP displacements masked) with #115. It also
builds `harness2/` (below) at 4 and 16 codegen units and compares its drop-flag operations and
three helper drops. The raw output is [offline.log](offline.log).

| build | size | frame | normalized diff lines |
|---|---|---|---|
| #115 | 3,471 | 0x8f8 | - |
| model | 3,168 | 0x8f8 | 601 |
| `--features no_early_exit` | 2,873 | 0x6a8 | 734 |
| `--features one_acquire_user` | 4,464 | 0x9c8 | 1,137 |
| `--features consume_overrides` | 3,927 | 0x908 | 873 |
| `harness2`, 4 codegen units | 3,392 | 0x8f8 | 366 |
| `harness2`, 16 codegen units | 3,802 | 0x908 | 880 |
| `harness2 --features question_tail`, 4 units | 3,419 | 0x8f8 | 439 |
| `harness3` (`evmrpc` dependency crate at 4 units) | 3,477 | 0x8f8 | 146 |

## Observations (from #115, see offline.log)

- 0x2a04070 (permit wait, registered by RE-011-i3922-permit-wait) has exactly three direct
  callers: 0x2a227a5 (this poll), 0x2a2a2dd (eth_call poll 0x2a2a0e0) and 0x2a2d528.
- In state 0 the poll copies `request` and `state_override` to the stack, clears four drop
  flags with one `mov DWORD PTR [rbx+0x899],0x0`, copies both again and builds the 0x210-byte
  job value. At completion it drops, under those flags, the stack copies (0x899, 0x89a) and the
  captured arguments (0x89c, 0x89b).
- The `RawTable<(Address, AccountOverride)>` drop loop is inlined twice into the poll and calls
  the AccountOverride drop 0x29ef890, which has 29 direct callers in #115. The unwind paths call
  `drop_in_place::<Option<StateOverride>>` 0x29e9670 (12 direct callers).

## What the model establishes

1. With three users of `acquire` the permit future stays out of line, as in #115. With one user
   it is inlined (4,464 B).
2. The handler is an `async_trait` impl (async-trait 0.1.92; the jsonrpsee 0.26 server trait).
   The job is a `move` closure capturing `request` and `state_override` and is passed to a
   generic `run_expensive(name, job)`, whose nested futures are the permit wait and a
   `spawn_blocking` wait.
3. The flagged second copy of the arguments appears only with an early exit in the method body
   that folds to nothing. The model uses `if let Some(r) = None::<RpcResult<U256>> { return r; }`.
   This reproduces the 0x8f8 frame and the four-flag clear. The real source construct is
   **unknown**. Inference: the eth_call poll 0x2a2a0e0 shows the same pattern, so it comes from
   shared code (a macro or wrapper), not from this one method.

## harness2 (added in a later run)

`harness2/` is the `consume_overrides` layout (modules `expensive_call_limiter` and `evm_rpc`;
the eth_call job applies its overrides by consuming the map) with three changes:

- `run_expensive` ends with `let out = blocking(name, move || job(state, name, permit)).await;
  out.map_err(Into::into)` instead of a second `?`.
- The handler builds `let args = (request, state_override);` and the job closure captures that
  tuple.
- The estimate job takes the tuple by value and drops it whole.

What the committed output shows (offline.log):

1. At 4 codegen units all 30 drop-flag stores and compares on the coroutine flags
   (`[rbx+0x420..0x422]`, `[rbx+0x898..0x89c]`) are the same, in the same order, as in #115. With
   the old `?` tail (`--features question_tail`) there are 33 (extra flag checks on the normal
   return paths). At 16 units there are 29.
2. At 4 units the poll calls the same kinds of drops in the same places as #115: the error path
   after the permit wait calls the input drop out of line (#115 0x29ebee0), and both normal exits
   inline the `RawTable<(Address, AccountOverride)>` loop and call the AccountOverride drop.
3. Three helper drops of that build have 0 normalized diff lines against #115: the
   AccountOverride drop 0x29ef890 (213 B), `drop_in_place::<(TransactionRequest,
   Option<StateOverride>)>` 0x29ebee0 (288 B) and `drop_in_place::<Option<StateOverride>>`
   0x29e9670 (224 B). All three are already registered on main; this packet registers nothing.
   Normalized means branch targets and RIP displacements are masked, so this is not a byte match.
4. This is the configuration the next-step note below asked for: the
   `(Address, AccountOverride)` drop is inlined into the loop and the AccountOverride drop is
   called on bucket+0x18, as in #115.

The poll itself is still 3,392 B against 3,471 B (366 normalized diff lines): register and
stack-slot assignment differ from the first instructions on. #115 also makes one more 0x210-byte
copy of the arguments in state 0 (four memcpy calls against three). The 4-unit setting is a
search result for this small model, not a claim about the #115 build, whose crate is much larger.

## harness3 (added in a later run)

`harness3/` is a cargo workspace: the `harness2` code moved into a dependency crate `evmrpc`
(`[profile.release.package.evmrpc] codegen-units = 4`, rest of the profile as before), the bin
only installs jemalloc and takes the entry points' addresses. One source change against
`harness2`: the estimate job closure again captures `request` and `state_override` separately
and builds the tuple inside the call (`estimate_job(state, (request, state_override), name,
permit)`). With that, state 0 makes the same four argument copies as #115.

Output (offline.log): 3,477 B against 3,471 B, 642 against 644 instructions, frame 0x8f8, 146
normalized diff lines, all 30 drop-flag operations equal. The AccountOverride drop and the
`Option<StateOverride>` drop again give 0 normalized diff lines. The input drop is now the
closure's drop glue, so the tuple-drop pattern finds no symbol. The remaining diff lines are
register and spill-slot choices (for example #115 spills the task context to `[rsp]` at entry,
the model keeps it in r13). The same source in the bin crate at 4 units gives 3,477 B and 150
lines (scratch run, not in offline.log). For the harness2 source in this
dependency layout, a sweep of the `evmrpc` unit count 1..16 found only 4 close (362 lines; scratch
run, not in offline.log).

## Unknowns and the next step

- (harness3) The poll is 6 bytes longer and allocates registers differently. The real
  early-exit construct is still unknown (see point 3 above); it is the first thing to vary. The notes below are about the first model (`harness/`).

- Registers already differ after the frame setup (7 equal leading instructions).
- In the model at 12, 16 or 24 codegen units, the AccountOverride drop is inlined into an
  out-of-line 448-byte `RawTable::drop`. So the table drop is not inlined into the poll, and no
  `drop_in_place::<Option<StateOverride>>` call remains. At 8 units the table drop is 224 B with
  the AccountOverride drop out of line. That is the size of 0x29e9670, with 35 normalized diff
  lines (register assignment). But the poll then grows to 3,927 B with a 0x908 frame. At 1 and 4
  units the poll changes shape completely. The codegen-unit sweep lines are in offline.log.
  The 224-byte comparisons are the last two lines of offline.log.
- So the unit placement decides this inlining, not the type. A mono-item listing of the model
  (`-Zprint-mono-items`, a diagnostic run that is not part of the recipe and has no committed
  output, so treat this as an inference) puts the table drop in the hashbrown unit. There the
  AccountOverride drop's only caller is `drop_elements`. The `consume_overrides` feature
  applies the overrides by consuming the map (`for (address, account) in overrides`), as
  override application has to. That adds a `RawIntoIter` user in the same unit, and at the
  default 16 units the table drop becomes 224 B (37 normalized diff lines against 0x29e9670,
  last line of offline.log). The poll does not get closer, though (3,927 B, frame 0x908): it now
  calls the `(Address, AccountOverride)` tuple drop out of line, where #115 calls the
  AccountOverride drop 0x29ef890 directly.
- Next step: find the user that keeps the tuple drop inlined while the AccountOverride drop stays
  out of line. Candidates are the other #115 callers of 0x29ef890 (0x29ea680, 0x29eadd0,
  0x29eba30, 0x29ebee0). Then fold `consume_overrides` into the model.
