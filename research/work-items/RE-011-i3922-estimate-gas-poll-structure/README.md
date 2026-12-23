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
counts direct calls in the #115 `.text`, builds three variants of `harness/` and compares the
normalized instruction stream (branch targets and RIP displacements masked) with #115. The raw
output is [offline.log](offline.log).

| build | size | frame | normalized diff lines |
|---|---|---|---|
| #115 | 3,471 | 0x8f8 | - |
| model | 3,168 | 0x8f8 | 601 |
| `--features no_early_exit` | 2,873 | 0x6a8 | 734 |
| `--features one_acquire_user` | 4,464 | 0x9c8 | 1,137 |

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

## Unknowns and the next step

- Registers already differ after the frame setup (7 equal leading instructions).
- In the model at 12, 16 or 24 codegen units, the AccountOverride drop is inlined into an
  out-of-line 448-byte `RawTable::drop`. So the table drop is not inlined into the poll, and no
  `drop_in_place::<Option<StateOverride>>` call remains. At 8 units the table drop is 224 B with
  the AccountOverride drop out of line. That is the size of 0x29e9670, with 35 normalized diff
  lines (register assignment). But the poll then grows to 3,927 B with a 0x908 frame. At 1 and 4
  units the poll changes shape completely. The codegen-unit sweep lines are in offline.log.
  The 224-byte comparison is the last command in offline.log.
- So the partition, not the type, decides this inlining. In #115 the unit that holds the table
  drop loop has several AccountOverride drop callers (0x29e9670, 0x29ea680, 0x29eadd0,
  0x29eba30, 0x29ebee0). The next step is to add those owners (the eth_call future and input drops
  are already in the harness) and to search unit placements with the codegen-unit simulator in
  research/work-items/RE-012-node115-tcp-write-polls/cgusim.py.
