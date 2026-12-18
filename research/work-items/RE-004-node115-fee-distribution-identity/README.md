# RE-004: node #115 fill-fee distributor identity attempt (negative result)

- Component: `fees` (issue #3913); work queue RE-004.
- Bounded subject: `0x3c1ae50..0x3c1b378`, the fill-fee ledger distributor.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base source commit: `0602b866918538e8f75ef52f1abdb7814808d3f7`.
- Claim status: target addresses, constants and layouts below are observations; function and field names are inferred; compiled identity is unresolved.
- Result: **negative / no byte identity**. No byte-window registration and no progress-gate change are requested. The fees identity gate remains false.
- Behaviour is already covered by `fees-credit-distribution-115`; this packet is an independently authored Rust build attempt and static layout evidence, not a new behaviour acceptance claim.

## Reproduce

Compiler and build: `rustc 1.95.0 (59807616e 2026-04-14)`, `cargo +1.95.0 rustc --release --offline --locked -p fee_credit_115 -- --emit=obj`, opt-level 3, overflow checks on, default codegen units, no LTO. The lock file pins indexmap 2.10.0, hashbrown 0.15.2 and equivalent 1.0.3. The source is safe, independently authored MIT Rust. Analysis is static; no captured executable is run.

```sh
python3 research/work-items/RE-004-node115-fee-distribution-identity/verify.py
python3 research/work-items/RE-004-node115-fee-distribution-identity/verify.py --build
(cd research/work-items/RE-004-node115-fee-distribution-identity && sha256sum -c MANIFEST.sha256)
```

Default mode authenticates the full target, binds the source and candidate digests, replays the candidate relocation records and requires the recorded mismatch. `--build` performs two fresh offline locked builds, requires identical candidate bytes, relocations, focused disassembly and FDE rows, and checks the target FDE rows. It needs pyelftools, GNU objdump/readelf and the cached locked crates. `--write` regenerates the negative evidence from a fresh build; it does not register or assert a match.

Files:

- `harness/`: the safe Rust attempt and locked build.
- `candidate.bin`: the exact 1,302-byte rebuilt distributor, and no other function.
- `comparison.json`: target/candidate extents and digests, source digest, 42 actual candidate relocation fields, full raw and non-relocation difference offsets, and decoded FDE rows.
- `target-disassembly.txt`, `candidate-disassembly.txt`: full focused bodies with candidate relocations.
- `target-unwind.txt`, `candidate-unwind.txt`: raw FDE row tables.
- `MANIFEST.sha256`: packet file integrity.

## Comparison result

| Measure | Result |
| --- | ---: |
| Target FDE extent | `0x3c1ae50..0x3c1b378`, 1,320 bytes |
| Rebuilt symbol extent | `0x0..0x516`, 1,302 bytes |
| Extent delta | 18 bytes short |
| Candidate relocation fields | 42 fields / 168 bytes |
| Raw-equal bytes in the equal-length target prefix | 111 / 1,302 |
| Equal non-relocation bytes in that prefix | 103 / 1,134 |
| Relocation-qualified identity | **false** |
| Raw identity | **false** |
| FDE rows | **different** |

The prefix comparison uses only the candidate's 42 actual four-byte PC32/PLT32/GOTPCREL relocation fields. The final 18 target bytes are reported as an uncompared tail, not masked or transplanted into the candidate. A separate negative control pads the candidate with that tail solely to require the equal-length comparator still to reject it. A one-bit candidate corruption changes the bound digest. These controls do not create a normalization claim.

This is **not a near match**. Besides the conversion control-flow difference described below, register allocation, stack slots, instruction scheduling and loop shape differ broadly. The small equal-byte count must not be presented as partial byte-window credit. Both FDEs have length `0x4c` and 16 rows, and their prologue rows agree through offset `0x11`; the target epilogue rows begin at `0x4d1`, while the candidate's begin at `0x4b6`, so no unwind match is claimed.

## Target observations

Coordinates are ELF virtual addresses. The full FDE gives the exact subject boundary; comment seeds or section membership are not used as boundaries.

### Record and ledger layout

- The primary record is represented in the harness as `Primary { amount: Wei, recipient: Address }`: the target reads the amount at record `+0x08` and the 20-byte recipient at `+0x10`. An `Option<(Address, Wei)>` field order is not consistent with these reads.
- The initial user lookup is retained across the primary updates. The inner ledger is at user value `+0xa0`; the six-word cell is written at `+0x28` (protocol), `+0x20` (gross minus rebate minus protocol), `+0x18` (primary amount), and the primary recipient's cell at `+0x08`.
- The recipient lookup calls `0x4718060`, distinct from the plain `or_default` instantiation at `0x4717c50`. Its key pointer is a second argument. Static inspection of its FDE `0x4718060..0x471813c` shows default-state initialization on the vacant path, not on the occupied path. The harness's explicit `user_or_default` wrapper reproduces that call shape; the helper body itself is not reconstructed or compared here.
- Split rows are 32 bytes: numerator at `+0`, 20-byte recipient at `+8`. The target keeps the copied recipient at stack `0x90` and uses a `0xa8`-byte local frame. In this build, `rows.iter().copied()` reproduces the raw row-pointer family, recipient slot and frame size. This is a reproduction observation, not a recovered source-text proof.

### Conversion and loop constants

The following constants were read directly from target data and are visible at their uses in `target-disassembly.txt`:

| Address | Value |
| --- | ---: |
| `0x459510` | 100000.0 |
| `0x4590b8` | 1.01 |
| `0x459010` | positive infinity |
| `0x459090` | 2^64 |
| `0x459360` | 2^63 |
| `0x458d58` | 2^64 - 2048 |

At `0x3c1b21b..0x3c1b266`, the target has an infinity/NaN-to-zero branch, an explicit 2^64 clamp, the split `cvttsd2si` conversion, then zero and 2^64-2048 conditional moves. The retained candidate instead emits a branchier signed-conversion CFG at candidate offsets `0x3b5..0x42f`. A standalone nested conversion can produce the target-like straight sequence, so the unresolved question is the conversion's full-loop code-generation context, not the already accepted arithmetic behaviour.

## Implementation attempts and limits

The retained source uses the corrected primary layout, keeps the initial user cell, uses explicit non-inlined user-entry wrappers, `rows.iter().copied()`, and `remaining.checked_sub(payout)`. Other functions in the crate only supply call/inlining context; this packet compares no helper, map, credit, state-getter or report-hook body.

Bounded conversion attempts were stopped after these reproducible outcomes:

| Attempt | Distributor extent / outcome |
| --- | --- |
| Retained nested conversion | `0x516` / 1,302 bytes |
| `#[inline(always)]` conversion helper | `0x516`; same residual conversion CFG |
| `mutable_nested`, `match_form`, positive form | `0x516`; no identity |
| Sequential clamp form | `0x50f`; emitted `minsd`, unlike target |
| `checked_sub`, explicit nonnegative guard, removing helper inline attribute | no code change in the tested forms |

No compiler flags, unsafe assembly, binary patching, artificial masks or target-byte transplantation were used to improve the result.

The following gaps remain explicit:

- **Whole-body code generation:** the candidate is not relocation-qualified, and the mismatch is much broader than one opcode or relocation.
- **Helpers and call targets:** target callees are observations only. SmallMap/BigMap and user-entry implementations are out-of-line stand-ins, not recovered types or claimed bodies.
- **Data and report hook:** Location structures, floating constant addresses and the report-hook GOT destination are not linked or matched by this object-only attempt.
- **Types and names:** `Primary`, `Distribution`, ledger field names and map names are inferred from accesses. Padding and generic stand-ins reproduce layout/codegen constraints but are not recovered source declarations.
- **Whole ELF:** no link, relocation placement, section layout, node build or binary-equivalence claim.
- **Registry/gates:** `research/byte-windows/fp-fees.json` is unchanged; no catalogue denominator or milestone is advanced.

Next question: which source-level loop and conversion context produces both the target's straight `cvttsd2si`/`cmovb`/`cmova` sequence and its register/stack allocation across the entire 1,320-byte FDE? Only a fresh full-body relocation-qualified match with matching FDE rows should reopen registry consideration.
