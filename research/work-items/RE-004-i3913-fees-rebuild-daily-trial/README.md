# RE-004 #3913: daily active-trial fee selection

Component: fees. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference commit: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`.
New independently authored Rust: `src/node115-fees/src/daily_trial.rs`.
Claim: recovered daily trial overlay, validated against static interpretation
of all 93 instructions in the 419-byte selection region. No gate changes,
whole-function identity, native execution or whole-node equivalence claimed.

## Gap and overlap

The fee component lists `src/node115-fees` as an implementation path. Latest
scope, catalogue and all-branch history were inspected before selection.
The seed catalogue has no inferred-address seeds. The existing
`RE-004-node115-fee-tier-selection-115` packet explicitly excludes
`0x54c3d64..0x54c3ee5`; `selection::select_state` refuses `ActiveTrial`.
The trial crate and lifecycle start path implement starting trials, not this
daily transition. Prior worker increments cover solvency references, traversal
ABI and scale-bridge contracts; this packet does not repeat them.

The new date-aware `select_daily_state` composes the existing VIP/MM/stake
selection with `overlay_daily_trial`. Its integration test demonstrates the
old API's refusal and the new retained/expired results on the same active
record. The old date-free API retains its refusal contract.

## Original observations

All addresses are ELF virtual addresses. The actual parent FDE is
`0x54c2af0..0x54c4508`; **the selected region is not a function boundary**.
`observations.txt` preserves instruction bytes, including the input and
output xrefs, without a whole-function dump. The replay pins the ELF digest,
FDE, `1.0` at `0x4592b0`, and relocation slot `0x64e6a50 -> 0x3c18260`.
That state reader is called at `0x54c2c2b` with the result at stack `+0x280`.
Caller ECX is saved to stack `+0x14` at `0x54c2b11`.

The interpreted region is `0x54c3d45..0x54c3ee8`. It has no calls or new data
relocations. Its live-ins are the already discounted four selected rates,
current staking level, stake table pointer/length/end, old trial request/date,
current packed date and `xmm0 = 1.0`. The preceding stake-table loads and
following record stores are retained. Outside-path memory, allocation and
parent helper effects are not simulated by this isolated region check.

Observed branch behavior:

* No old trial: record tag 2, date word 0, no retained trial.
* Re-scan stake rows in storage order; stop at the first ordered threshold
  above the level. NaN does not stop the scan. Discount only positive request
  rates; negative rates and signed zero retain their bits.
* Benefit is any positive **subtraction** of selected minus adjusted request.
  `maxpd` with positive zero turns unordered differences into zero; equal
  infinities do not confer benefit. No benefit gives tag 1 and current date,
  even if the trial is also past its end.
* With benefit, `jle` compares packed dates as signed 32-bit integers. The end
  date itself is retained; only a strictly later date gives tag 0/current date.
* Retention gives tag 2/date 0, keeps the old end and original request, replaces
  the saved four rates with today's selected rates, and takes the adjusted
  minima. Equal minima take the trial operand (including its signed zero);
  a NaN trial operand preserves the selected operand.
* Newly selected level and factor are unaffected. The record writer stores
  tag/day at `+0/+4`, request at `+0x30`, new saved rates at `+0x50`, and end at
  `+0x70`. These metadata words are exposed, without guessing their downstream
  bookkeeping effects.

Names such as benefit/expired/retained are interpretations of these branches.
Native dates are packed bits, **not** the CE-day abstraction used by other
model APIs. The new API explicitly names this input; it does not convert it.

## Reproduce and verification

From repository root, offline on Linux with rustc 1.95.0, Python and Capstone:

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-daily-trial/replay.py
cargo test --offline --locked -j 2 --manifest-path src/node115-fees/Cargo.toml --target-dir work/worker28-round5/tests
make doctor > work/worker28-round5/doctor.log 2>&1
make verify > work/worker28-round5/verify.log 2>&1
make reproduce > work/worker28-round5/reproduce.log 2>&1
```

The replay builds the existing dependency graph twice into new directories
under ignored `work/`, with Cargo offline/locked and at most two build jobs.
It compiles the authored probe with rustc edition 2024 and opt-level 2, and
executes **only the reconstructed probe**, never captured node code. It
writes no tracked files and checks archived observations/results exactly.
The static interpreter is the existing `tools/x86_115.py` plus the prior
selection packet's SSE decoder; neither is changed. This is ISA interpretation,
not hardware differential execution. Default nontrapping binary64 arithmetic
is assumed; floating exception flags, signaling NaN behavior and FTZ/DAZ modes
are outside the claim.

`results.json` records 444 bit-for-bit output comparisons, 93/93 instructions
visited, four detected branch/predicate mutations, and equal outputs from two
fresh Rust builds. Cases cover no trial, before/on/after end, signed date
ordering, empty and multirow stake schedules, threshold boundaries, NaNs,
infinities, negative rates, signed zero, and seeded mixed cases. Source mutation
controls are not claimed. No normalization masks or byte-identity percentage
are used: Rust machine-code identity is unmeasured.

`validation.txt` retains compact command outcomes; doctor, verify, reproduce,
and all 122 crate tests passed. Ghidra is unavailable according to doctor;
this packet uses static ELF parsing and instruction interpretation. Full suite
and catalogue are coordinator-owned and were not run here.

## Remaining gaps

The parent function's allocator, volume/staking inputs and map updates are
outside this new proof. Other existing model APIs use abstract dates and the
old lifecycle `expire_trial_if_due` behavior; this change does not silently
replace that API or claim it agrees with the daily path. The metadata consumer
that records cooldown/completion is the next concrete question. Raw compiled
identity, full helper closure, calendar conversion at integration boundaries,
and integrated node behavior remain open.
