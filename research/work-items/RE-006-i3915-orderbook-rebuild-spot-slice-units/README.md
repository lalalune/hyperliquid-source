# RE-006 #3915: recover spot TWAP quantity units at the matcher handoff

Component: orderbook. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`. New code/evidence: MIT.

The integrated engine used the perpetual quantity planner for spot books.
For total 1,000,000, duration 600 seconds, counter 1, no jitter and limit price
103, it submitted 116,500 units. The original spot branch submits the whole
1,000,000. The new `twap::spot_quantity::plan` selects the established spot notional units,
and `TwapEngine::execute_slice` dispatches by the existing market family.
The end-to-end Rust regression now fills the million-unit resting ask and
finishes/removes the TWAP instead of submitting a smaller slice.

## Prior work and bounded gap

Read the orderbook registry and empty `research/catalogue/seed-candidates.json`
(no reference-address seeds), the priority/expiry packets, TWAP advance-source,
quantity-source, and `RE-006-twap-slice-115`. The latter already identifies the
spot constants; this is recovery of missing Rust behavior, not a claim to have
discovered them. Its captured-instruction evaluator was not run. Existing
quantity Rust implements only the perpetual constants, and no spot planner
existed at this base. No shared registry, earlier packet or gate is changed.

## Original observations

All addresses are linked ELF VAs, with exclusive ends. `verify.py` authenticates
the ELF, decodes actual `.eh_frame` records (not next-start estimates), and checks
both complete spot intervals: `[0x5a31640,0x5a321b9)` and
`[0x5a32be0,0x5a33759)`, each 2,937 bytes / 666 decoded instructions.
Their hashes, 38 selected instruction facts with original bytes, call xrefs,
and indirect-call relocation bindings are in `static.json`.

* The state loads at `0x5a31a2e`, `0x5a31a37`, `0x5a31a43` select filled,
  counter and total. Target-minus-filled borrows to advance at `0x5a31e24`.
* `0x5a31e5b..0x5a31e6e` multiplies remaining by price. Overflow OR unsigned
  product **greater than** 3,000,000,000 enters the bounded-slice branch.
  Equality goes straight to the zero/result test with the whole remainder,
  bypassing significant-digit rounding.
* `0x5a31e74..0x5a31e9a` forms `ceil(1,200,000,000 / price)` using quotient,
  remainder and `sbb`. A price above the numerator yields one.
* `0x5a31f1d..0x5a31f7c` composes the saturating average-times-three-plus-one
  cap, scheduled due amount, minimum and remaining total in that order.
  `0x5a31f85` skips five-digit rounding at/beyond the terminal counter.
* `0x5a3213e` writes the selected size at output +8; `0x5a3214a` writes price
  at +0x20. Zero or target below filled calls advance `0x5a13f70` at
  `0x5a3218a`. The twin calls `0x5a14c30` instead.
* Every decoded twin instruction compares equal after resolving RIP operands
  to absolute targets and internal branches to relative offsets, except this
  one explicitly reported advance target. No external call/data target is
  masked. This is target-to-target comparison, **not Rust byte identity**.
  Both floor call sites bind through `0x64e8680` to `0x63effe0`; the FMA
  slot `0x64e0fd0` binds to `0x63f0210`. The retained output lists other calls
  and relocations without claiming their implementation closure.

## Implementation, controls and reproduction

Run from the repository root on the assigned Linux checkout:

```sh
make doctor verify > work/worker22-doctor-verify.log 2>&1
bash research/work-items/RE-006-i3915-orderbook-rebuild-spot-slice-units/replay.sh
```

`replay.sh` supplies the exact offline debug/release, static, lint and formatting
commands and limits Cargo to two build jobs. It runs only reconstructed Rust;
no captured node/visor execution or emulation. Tool versions, source/lock hashes
and baseline revision are in `validation.json`. Original test output is in
`before.log` and `checks.log`; temporary verbose build logs remain under `work/`.
No new dependencies or manifest changes are needed. Final source lives solely
inside the existing orderbook crate. An initial attempt to share the planner by
editing `node115-twap-quantity/lib.rs` failed `make verify` because the prior
quantity-source packet pins that file. That edit was reverted exactly; the spot
module reuses the licensed schedule arithmetic without changing pinned source.
The subsequent focused tests and verification were rerun. No manifest was
rewritten and no verification failure was bypassed.

Before implementation, the new matcher test failed with `Sz(116500)` versus
`Sz(1000000)` (exit 101). After implementation, unchanged perpetual quantity tests pass 4/4 and
focused TWAP engine/spot quantity tests pass 12/12 in both debug and release. Existing quantity
coverage includes 12,000 rational/binary64 reference vectors. The three new
quantity tests cover threshold below/equal/above, ceiling minimum, price above
minimum notional, terminal rounding bypass, zero/overfilled decisions, product
overflow, and 2,016 exact price-unit scaling comparisons, including jitter.
One initial handwritten expected value at price 3001 was corrected:
`ceil(1200000000/3001)=399867`, rounded down to 399860, not 399870.

Seven in-memory static corruption controls bypass digest/FDE authentication and
are rejected by the selected instruction contract: perpetual threshold,
perpetual minimum, inclusive threshold, altered overflow composition, removed
ceiling adjustment, altered terminal branch, and wrong advance callee.
The pre-fix matcher failure independently rejects the prior family dispatch.
Static and Rust checks are complementary; their finite cases do not prove
all possible inputs or native ABI equivalence. Unchanged quantity-crate clippy with warnings
as errors, changed Rust formatting checks, and `git diff --check` pass.

## Limits and next question

No gate requested. No compiler-produced byte comparison, whole-component
identity, captured execution, or live scheduling claim. The existing planner's
valid timestamp and nonzero-price domain, returning diagnostic-helper assumption,
and selected FMA hardware semantics remain in force. Native tree/heap ABI,
allocator, software FMA fallback, status/event construction and complete matcher
closure are not established by this change. The logical engine test uses the
existing unbounded risk oracle; it proves quantity dispatch and the resulting
reconstructed matcher transition, not native risk equivalence.

Next: recover the exact slice-result-to-filled-state update and its event/error
ordering in both native matcher callers before extending their integration.

Repository refresh limitation: initial `git pull --ff-only origin main` failed
with `fatal: fetch-pack: invalid index-pack output`. Two `git fetch origin main`
attempts timed out (exit 124, first also reporting unexpected sideband disconnect).
HEAD and the cached origin/main remain the stated base. Newer remote work could
not be checked; the coordinator must recheck overlap before integration.
