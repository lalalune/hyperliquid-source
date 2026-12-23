# RE-009-i3923-pair23-A-sampled-apply

The Rust API names and mutation results below describe the independently
tested implementation at `f650f61a5783b80ebb995c6efcc64b2b3cb05b6e`.
Integration retains the upstream `apply_block_timed_115` implementation
from `f5dbbcda3445770eb8e578a476098f4cf441a0ff`. See the
`apply_block_emulation_115` test for the additional hook-order and
all-ones observer checks on this implementation. The original static
observations and negative controls remain attached to the tested revision.

**Question.** What changes at the call boundaries of the second ABCI
`apply_block` body when sampling is enabled, disabled or interrupted by an
error? Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `abci`, issue #3923. The reference is
`979e2fa219541d989738686f494d3d5c00d0d557`. The two source inputs,
existing fixture packet and interpreter were unchanged at
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.

## Observations

[The previous apply packet](../RE-009-i3923-apply-block-emulation-115/README.md)
compared call sets but only interpreted 0x5a04e40. The
[timer packet](../RE-008-abci-step-timer-115/README.md) established
the four static sites. Here [verify.py](verify.py) follows the actual
control flow in the second FDE, including early exits, over constructed
state. The captured binary is only read as data.

The direct call at ELF VA 0x5618710 reaches [0x5a06600,0x5a07eb6),
6,326 bytes by the target FDE. [sites.txt](sites.txt) gives the bytes.
The first clock call at 0x5a06624 precedes all guards, even failures.
The state pointer is at engine +0x450. The feature test uses state
+0x170a and the freeze tag and value use +0x1c58 and +0x1c60.
These differ from +0xb9a, +0x10e8 and +0x10f0 in the first copy.

Each conditional call uses RDI = state +0x12a0, ESI = tag and
RDX = rsp +0x1b8. Exactly the qword 0x8000000000000001 suppresses
the call. The four loads test this word independently. Tags are observed,
names inferred using `src/node-runtime/src/aux/steps.rs`.

| Call to 0x5b2a130 | Tag | Last observed boundary before sampling |
| --- | --- | --- |
| 0x5a067ec | 1 BeginBlock | 0x5483f50, before action allocation |
| 0x5a06b29 | 2 DeliverSignedActions | 0x54864a0, before zipping results |
| 0x5a06e11 | 3 EndBlock | 0x5486720 and, outside replay, the two TLS calls and decrement |
| 0x5a0784c | 4 Commit | 0x5a08720 and both alternatives of the freeze comparison, before return stores |

The sampler refreshes the shared qword and dword at 0x5b2a1f6 and
0x5b2a1f9. A skipped step leaves the previous reading for the next
active step. For example, on `b01` with mask 5 the calls carry tags
1 then 3 and tag 3 receives the update from tag 1. On replay height
failure `c04` and digest mismatches `e11` through `e14`, mask 15
reaches tags 1 through 3 only. First-stage guards produce no samples.

## Implementation and comparison

The existing primary entry point and new `apply_block_sampled_115` in
`src/node115-abci/src/apply_block_115.rs` share the core transition.
The sampled copy passes the running clock through explicit external
hooks. The test in `src/node115-abci/tests/apply_block_emulation_115.rs`
checks the ordered events, arguments delivered to hooks, projected
return fields or exact failure, and all 11 logical post-state fields.

[Interpretation log](interpret.log) records FDE hashes and every
unvisited address before 0x5a07c12. The script checks target identity,
the adapter edge, the four direct call sites and the pinned shared
fixtures. It interprets the complete second body until return or a
diverging call. Five changed callees are given the corresponding
primary stub contracts. All hooks operate on constructed data.
The larger state lives in a separate memory range. Only the targeted
fields are populated. Hook-written height and freeze updates are
copied at their respective boundaries. No target files are written.

[Samples](samples.jsonl) are the differences against the SHA-pinned
primary vectors. For every trace, the second FDE independently had
equal non-sampler observation fields. Each row gives the case ID, a
four-bit mask (bit zero for tag 1), the word supplied for present
steps, and tuples of event insertion index, tag, incoming seconds and
nanoseconds. The simultaneous caller and sampler hooks use a synthetic
entry clock and distinct deterministic refresh values. Event indices
come from the preceding call site, including the TLS decrement when
present. No target instruction is replaced for positive comparisons.

| Measurement | Result |
| --- | --- |
| Original constructed inputs | 76 |
| Distinct traces, including all 16 masks for the normal empty block | 166, with 126 returns and 40 diverging outcomes |
| Caller fills 0xa5, 0x00 and 0xcc | 498/498 agree |
| Observed tags 1, 2, 3, 4 across those 166 traces | 71, 69, 69, 63 |
| Instruction addresses reached in this FDE | 1,066/1,247 |
| Decoder mutation controls detected | 10/10 |
| Rust mutation controls detected | 3/3 |

[Offline Rust log](rust.log) includes the host test, cross-check and
restored rerun. In a disposable copy, apply each of these changes
individually and rerun the same Cargo test. Restore between trials.
Each failed at `a04_guard_freeze_above_passes`.

1. Compare the sampler word against `1 << 63` instead of the next value.
2. Pass `&mut checkpoint.clone()` to `sample_step`, discarding the update.
3. Move the EndBlock callback immediately before the TLS decrement guard.

## Reproduce

Run from the repository root. Python 3.12.14, GNU objdump
2.47.20260726, rustc 1.95.0 (59807616e, LLVM 22.1.2), host
aarch64-apple-darwin, Darwin 25.6.0. Default Cargo test and check
profiles, one job, existing Cargo.lock SHA-256
`7914d92b477b3893a92034ca7d8962e61a87bbd2dca47f54c1f71c887e873dd4`.
The host build warns about an unused vendored snap field.
The paths in the log are relative to the isolated build copy.

```sh
p=research/work-items/RE-009-i3923-pair23-A-sampled-apply
python3 -B "$p/verify.py" >work/sampled-apply.log
cmp "$p/interpret.log" work/sampled-apply.log
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$PWD/work/sampled-apply-target"
rustfmt --edition 2024 --check src/node115-abci/src/apply_block_115.rs src/node115-abci/tests/apply_block_emulation_115.rs
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test apply_block_emulation_115
cargo check --offline --locked --manifest-path src/node115-abci/Cargo.toml --target x86_64-unknown-linux-gnu --test apply_block_emulation_115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

To regenerate the selected disassembly, run the following command.
Only unrelated nearest-symbol annotations and trailing spaces are dropped.

```sh
for span in 5618710:5618715 5a0661f:5a06638 5a06687:5a066b5 5a0671a:5a06727 5a067ad:5a067f1 5a06af4:5a06b2e 5a06db6:5a06e1e 5a077d9:5a07851 5b2a1ec:5b2a1fd; do
   objdump -d -Mintel --insn-width=16 --start-address=0x${span%:*} --stop-address=0x${span#*:} artifacts/node/115/hl-node | sed -nE '/^[[:space:]]+[a-f0-9]+:/ { s/ +<[^>]+>$//; s/ +$//; p; }'
done
```

## Remaining limits

157 instructions from 0x5a07c12 onward and 24 earlier instructions
were not observed, including unwind paths and cold allocation code.
Only the selected caller edge was decoded in the adapter because the
shared interpreter does not decode the instruction at 0x56186d3.
Clock, sampler, TLS, allocation, diagnostics, action execution and
root helpers remain call boundaries. The independent inner timer in
0x54864a0 is outside this comparison. Inputs varying sampler presence
test branch behavior and do not establish live reconfiguration.
No linked Linux execution, two-build byte comparison, relocation
masking, data, vtable or unwind identity claim is made. No authenticated
checkpoint, real block sequence or native root has been verified.
No gate change. Next compare the inner action timer and its separate
checkpoint with these outer calls on the same rows.
