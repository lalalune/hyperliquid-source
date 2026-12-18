# RE-001 #3914: paired valuation feeding agent-sweep ownership

- Component: `l1-shared`, cross-cutting assets/agent-removal caller ownership.
- Sole target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source baseline: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`.
- Status: full bounded helper contract with symbolic external returns,
  independently authored MIT Rust, and static instruction comparison.
  No native target execution, machine-code identity claim, or gate change.

## New proof and ownership

The preceding `RE-001-i3914-l1-shared-ownership-tag3-net` packet explicitly
leaves the two results of `0x4215360` opaque. This packet resolves that complete
667-byte FDE, `[0x4215360,0x42155fb)`, including both rounding paths, overflow
flags, metadata routing, error exits, and the five-pointer caller ABI.
The existing `loc-edge-42155ee` packet maps a panic Location; `gate-callee`
maps the shared scaling helper. Neither establishes this paired computation.
The byte catalogue has no overlapping window at the inspected baseline.
`git log --all --grep=3914` was reviewed, including this worker's earlier
sweep, tag-2, and tag-3 commits. This work does not repeat their reductions.
The seed catalogue contains no inferred seeds. The component catalogue assigns
cross-cutting state to l1-shared, with foundation/assets dependencies.

Addresses are link-time ELF VAs. `records.json` preserves the section-derived
file offset, full-body SHA-256, caller-slice hash, and relocation bindings.
`observations.asm` retains all 182 original instructions with original bytes,
plus the short caller slice. Actual `.eh_frame` FDEs, rather than seed spans,
confirm this extent and caller `[0x36931e0,0x3693566)`.

At `0x3693447..0x3693489`, the caller constructs five pointers: matched value,
iterated value, saved context, iterated key, and saved pricing context. It
passes the output address in RDI and this pointer array in RSI. The callee
reads first product factors at pointer 0 `+8` and pointer 1 `+0x58`; second
factors at pointer 0 `+0x18` and pointer 1 `+0x78`. The index is the qword
through pointer 3. No business names for these factors are established here.

## Observed complete result contract

Let `D = 100000000000000`, and let both products use full unsigned 128-bit
multiplication of their two u64 factors.

1. The first amount is `ceil(product0 / D)`. The instructions call the u128
   divider, reconstruct its product with D, detect a nonzero remainder, and
   add one with carry. A nonzero high quotient word sets output flag 0 to 1
   and error code 3. A zero multiplicand paired with a nonzero rounded amount
   would set code 2, but this is algebraically unreachable: zero times any
   u64 is zero, hence the quotient and remainder are both zero.
2. The second amount is `floor(product1 / D)`. Before division it rejects
   `product1.high >= D`, exactly equivalent to a quotient exceeding U64_MAX.
   Its error flag is at output `+16`, with code 3 at `+17`.
3. Each admitted amount follows the same conversion rule below. The second
   lane still runs when the first lane reports overflow. A metadata panic in
   the first lane stops before the second lane. The two rate calls are not
   combined or cached: replay supplies separate symbolic returns and checks
   the original order and all scaling arguments.
4. Successful results use flag 0 and an unsigned qword at `+8` / `+24`.
   Error codes and successful payloads occupy a tagged layout; unused bytes
   and error payloads are not compared. In particular, the stack payload for
   the first error is not initialized by this helper. No source ABI claim is
   made for the Rust model's printed result representation.

For each nonoverflowing amount:

- Index 0 returns the amount divided by 100 using the observed reciprocal.
- Other indices call slot `0x64e78d0 -> 0x3bf61d0` with `(pointer2, index,
  pointer4)`. Zero rate returns successful zero, without metadata access.
- Nonzero rate calls `0x64e71b8 -> 0x434f790` with `(amount, index, rate, 0,
  pointer2+0x10)`. RDX is selected iff AL bit 0 is set; otherwise zero.
- Index 1 returns that selected value unchanged. Other indices must be
  strictly below the count at pointer2 `+0x38`; failure calls the panic
  helper through `0x64df830 -> 0x1680c10`, with Location `0x64768d8`.
- Metadata rows have stride `0x158`, based at pointer2 `+0x30`. A row with
  qword `+0x40 == 4` whose pointer at `+0x38` leads to bytes `48 59 50 45`
  returns the selected value unchanged. All other rows apply unsigned
  `min(value, 10000000000000000)`. The four comparison bytes are authenticated
  at target `0x459f10`; no larger string identity is inferred.

The divider slot `0x64dfaf8 -> 0x63efec0` is the established unsigned u128
quotient primitive also used by the prior gate-callee packet. Its arithmetic
contract is an explicit boundary here; its machine code is not reimplemented.
Rate/scaling results are symbolic inputs, not claims of realizable chain state.
All four slot bindings are checked as symbol-zero R_X86_64_RELATIVE records.

This proves why the tag-3 caller can discard an entire pair on either flag,
and why passing both flags does not itself prove signed-range safety. Special
metadata/index 1 can pass sign-bit-set values through to the caller's later
signed checks; ordinary metadata clamps those same unsigned values to 10^16.
The prior caller packet retains responsibility for its signed subtraction,
per-row saturation, and final sweep keep predicate.

## Replay and independent comparison

From repository root, no arguments or tracked-file writes:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-paired-valuation/replay.py
```

Requires Python 3.12, Capstone 5.0.7, pyelftools, GNU readelf, and pinned rustc
1.95.0. The evaluator decodes the authenticated whole helper and evaluates its
finite instructions over synthetic memory. Calls are symbolic boundaries:
u128 arithmetic, independent rate/scaling returns, and a panic outcome. It
never maps target bytes as executable or starts the captured node/visor.
Every evaluated load is bounded to initialized synthetic memory; unsupported
instructions, missing addresses, unexpected call arguments, and nontermination
fail the replay. The caller pointer construction and downstream flag reads
are also checked. There is no native execution of target code.

`model.rs` independently expresses the computation with u128 division,
remainder, and typed results. Replay compiles it afresh sequentially with
`rustc --edition=2021 -C opt-level=0` and `-C opt-level=2`, executing only these
new authored binaries under ignored `work/worker39-paired-valuation/`.
No Cargo dependency graph is invented. Both builds must agree on every
result and ordered call trace, including the amount passed to scaling.
No opcode normalization, relocation masking, or raw-byte equality is claimed.

Fixtures cover both product lanes; zero and U64_MAX factors; D-1/D/D+1;
quotient overflow thresholds on either side; indices 0/1/count-1/count/MAX;
zero/nonzero rates; flags 0/1/2/3/255; both metadata comparisons; cap boundaries;
signed boundaries; and seeded random factors. Seven behavioral mutations
invert rounding/overflow/bounds decisions or change the scaling flag mask.
Each must change real fixture outcomes; evaluator failures do not count as
killed mutations. Shifted and truncated FDE controls must fail membership.
Counts, fixture/result hashes, unvisited addresses, and per-mutation outcomes
are recorded in `records.json`; actual final replay output is in `offline.log`.
The three unvisited instructions are precisely the impossible error-code-2
block proved above, not unexamined normal paths. This is 179/182 static
instruction reachability over conditional synthetic inputs, not native coverage.

## Validation and remaining gaps

`make doctor verify` passed; doctor reports analysis ready, exact rebuild not
ready. `make reproduce` passed for both retained artifact inventories.
Verbose logs remain under `work/`; `validation.txt` records exact commands,
versions, overlap refresh, and controller outcomes. Full suite/catalogue
validation remains assigned to the coordinator. No shared files are changed.

Assumptions: valid backing pointers/layouts, normal external returns except
the explicitly modeled panic, and the established u128 divider contract.
The rate/scaling functions' complete behavior, their side effects and unwind
paths, source field/type identities, all indirect callers, data ownership,
compiled source/target byte identity and whole-node equivalence remain open.
This closes a complete caller-conditioned helper contract, not its external
callee closure or the issue's full acceptance criteria. Next bind both pricing
calls to the concrete context/metadata data owners and integrate this paired
result with the established tag-3 reduction under realizable state fixtures.
