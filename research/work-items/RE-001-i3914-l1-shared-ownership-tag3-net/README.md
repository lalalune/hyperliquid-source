# RE-001 #3914: tag-3 signed net reduction and sweep ownership

- Component: l1-shared, cross-cutting caller ownership of agent removal.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source baseline: `4eeeee5152982b5106a7f052f66f3a27ceec6cca`.
- Final fetched main: `5314014a39a990d727d798ec75f5d1102739ea9f`.
- Status: static observations and independently authored conditional Rust model.
  No full-function byte identity, whole-component completion or gate change.

## Missing proof resolved

The prior sweep-selection packet treats all five results of `0x2c32960` as
opaque. The preceding tag2-zero packet resolves tag 2. This packet resolves
**tag 3's signed reduction**, including its caller ABI and zero/nonzero meaning.
It is not an account-existence test and not a sum of absolute quantities.
For the same bucket, a negative final result retains the owner just as a
positive result does. Two nonzero contributions can cancel to zero, allowing
the sweep to continue to tag 4; zero alone does not remove an owner.

The newly analyzed helper has actual FDE `[0x36931e0,0x3693566)` (902 bytes).
The dispatcher's FDE is `[0x2c32960,0x2c3323d)` and the selection callback's is
`[0x24e5f90,0x24e61af)`. Addresses below are ELF virtual addresses; records.json
retains section-derived file offsets and complete FDE body hashes. Analysis
completed for the bounded reduction and its caller connections; no broad
function-ownership census is claimed.

## Original observations

The signed-relative dispatch table at `0x60a778` sends tag 3 to `0x2c32d7b`.
The caller copies all 20 key bytes and calls slot `0x64e6498 -> 0x369a210`
with `(context+0x670, &key_copy)`. It then calls
`0x64e7b58 -> 0x36931e0` with:

```
RDI = preceding lookup result
RSI = context + 0x6c8
RDX = context + 0x80
RCX = context + 0x3ad8
```

The helper result passes unchanged through R14 to RAX at `0x2c330dc`.
There is no signed-range check in this tag branch. The selection callback
sets ESI=3 at `0x24e6069`, calls at `0x24e6071`, tests the entire RAX at
`0x24e6076` and branches to retention `0x24e60c0` on nonzero.
The lookup's default/lazy-state behavior is already covered by
`RE-001-node115-vault-weight-update/third-default` and `third-lookup`; this
packet does not reimplement or claim new coverage for that lookup.

Inside the aggregation helper, R13 starts at zero (`0x36932d6`). After an
iteration/lookup match, `0x3693447..0x3693489` builds five words for callee
`0x4215360`: matched-value pointer, iterated-value pointer, saved RDX,
address of the iterated key, and saved RCX. The callee writes its output at
`rsp+0x80`. This packet treats that output as explicit synthetic input,
without assigning business types or proving its realizable value domain.

Let A be the qword at result +8, B at +24, with flag bytes at +0 and +16:

1. If flag +16 is nonzero, skip the row. Otherwise test flag +0 and skip
   when nonzero. These compare the entire byte to zero, not just bit zero.
2. If both flags are zero, test **B first, then A**, as signed 64-bit values.
   Either negative operand reaches panic slot `0x64df6a0 -> 0x1680c30`.
3. Subtract A from B at `0x36934c4`. Since both admitted operands are in
   `[0,I64_MAX]`, their difference is signed-representable.
4. Add this signed difference to R13. On signed overflow (`jo 0x36934fb`),
   clamp to I64_MIN or I64_MAX and call the diagnostic slot
   `0x64e4ea8 -> 0x4524e40` with EDI=0. Continue iteration after it returns.
5. Return R13 without checking its sign (`0x369352c`).

Saturation is per row, not once after an unbounded sum. For contributions
`[MAX,MAX,-MAX]`, the result is 0 with one diagnostic. For
`[-MAX,-MAX,MAX]`, it is -1 with one diagnostic. `[17,-17]` returns 0,
while `[-17]` returns -17 and the sweep's tag-3 test retains the key.
These are conditional arithmetic fixtures, not captured chain state.

## Replay and independent comparison

From repository root, with Python assertions enabled:

```sh
python3 -B research/work-items/RE-001-i3914-l1-shared-ownership-tag3-net/replay.py
(cd research/work-items/RE-001-i3914-l1-shared-ownership-tag3-net && sha256sum -c MANIFEST.sha256)
```

Default replay does not modify tracked files. It writes sequential Rust builds
only under ignored `work/worker39-tag3-net`. Python, Capstone 5.0.7,
pyelftools, GNU readelf and pinned rustc 1.95.0 are required. No Cargo graph,
network access, native target execution or external service is involved.
`--write` is an author-only regeneration option for records and excerpts.

Replay authenticates the whole ELF, checks the three actual readelf FDE
extents, decodes their full bodies, checks tag dispatch and four symbol-zero
R_X86_64_RELATIVE call bindings, and checks 53 reviewed instruction contracts.
It then evaluates only the finite decoded reduction slice on synthetic stack
results, with helpers represented by explicit boundaries. The interpreter
executes no target bytes; calls are counted diagnostic events, and the panic
edge is an outcome. Lookup, iterator and valuation bodies are not interpreted.

Independently authored MIT model.rs uses an i128 intermediate and clamp,
compared with the decoded signed-overflow/conditional-move reduction at rustc
`--edition=2021 -C opt-level=0` and `-C opt-level=2`. All 4,789 sequences agree,
covering empty input; 0/1/2/255 flags; zero, signed maximum, sign-bit and
U64_MAX operands; cancellation; negative totals; and positive/negative overflow.
29 reduction instructions are reached; this is not full-helper instruction
coverage. Fixture and result hashes are in records.json and actual output
is retained in offline.log. No machine-code comparison or normalization masks.

53 one-byte instruction mutations are rejected by the semantic contracts with
the global digest check bypassed. Six separate mutations (five inverted
conditions and subtraction changed to addition) are run through the decoded
reduction and must change outcomes; per-mutant counts are retained. Six
shifted/truncated FDE controls fail membership. These controls distinguish
content checks from behavioral sensitivity; they do not exhaust all corruption.

## Overlap, validation and remaining gaps

Read the prior ownership sweep/tag-2 packets, gate-callee evidence and relevant
pricing/lookup packets. The pricing route at `0x3bf61d0` was already covered
by spot-routes and spot-index, so it was not duplicated. Focused latest-main
searches found only a panic-Location packet for `0x36931e0`, not its reduction.
The local byte-window registry has no entry naming that address. The seed
catalogue and final fetched revision are recorded in validation.txt. No prior
packet, source, registry, gate or generated file is modified.

Assumptions: valid backing layouts, normal returning diagnostic/helper calls,
and a supplied ordered sequence of outputs for successful iteration/lookup
matches. Original source names, iterator/map traversal closure, realizability
of helper outputs, full `0x4215360` result semantics, diagnostic side effects,
unwind behavior and complete identity remain unresolved. The supplied sequence
model cannot prove which rows a real state visits. This closes the downstream
net-result contract, not the complete 902-byte function. Next resolve
`0x4215360`'s two flag/value outputs for this five-pointer input. Full
suite/catalogue checks remain assigned to the coordinator.
