# RE-007 #3916 · Position-update margin selector across the opaque boundary

Worker nested-risk-076, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `35e1f98ed210f6f29a098700b47c42a10d8479a0`. MIT static evidence only.

## Question and scope

Which margin selector reaches the two summary routines when the position
update compares available margin before and after its change? The child
`src/node115-risk-user-state-ntl/opaque/Cargo.toml` has no dependencies.
Its black-box functions are ABI probes. The parent adapts the lookup and
subtraction. Neither supplies production summary behavior for this proof.

[Margin folds](../RE-007-node115-margin-folds/verify.py) lists the two
RIP-relative calls here. [Netting settlement](../RE-010-node115-netting-settlement/verify.py)
records both register calls as instructions. [Position summary](../RE-007-node115-position-summary/README.md)
identifies the dispatch arms. The added result is a checked relation between
all four calls, including the selector spill across the intervening helpers,
its propagation to both summary paths and the sign restriction on the last call.
The coordinator candidate is this relation in unregistered FDE
`0x4472010..0x4472b92`. No new byte membership, Rust implementation or gate.

## Observations

* At 0x44722a7 the GOT load into RBX resolves by R_X86_64_RELATIVE at
  0x64e8bb0 to 0x3beb700. It reaches both register calls without another
  definition under SysV callee-save rules. The two later calls use that
  slot directly. The verifier checks FDE records against their CIE and
  index, decodes four complete bodies and checks direct branch boundaries.
* Call 0x44722c6 takes mode 2. Its signed result M is saved at rsp+0x100.
  TEST and SETLE produce b = (M <= 0), stored at rsp+0x20. LEA supplies
  1 + 2b to 0x44722f9. This result is saved at rsp+0x108.
* The later load at 0x447259e doubles b in R9B at 0x44725c7. One path
  spills the doubled value back to rsp+0x20 and reloads at 0x4472616,
  including the overflow-report detour. The other carries it directly.
  INC then MOVZX supply the same 1 + 2b to 0x4472782.
* The fourth call at 0x44727df uses mode 2. Every entry path to it passes
  the signed comparison of post + 100 against the saved prior result
  (overflow bypasses it), the M > 0 guard and the negative RBX test.
  Thus it requires post + 100 < prior and cannot follow a mode-3 pair.
  This does not determine the whole adjusted RBX formula.
* CL and R8B reach 0x3beb901 directly or via EBP/EBX around 0x455cb20.
  The aggregate path goes through 0x3beb7cf to 0x3beb980 and spills
  the bytes separately at rsp+0x1c and +0x18 before 0x3bebbaf. Both
  position calls resolve to 0x448b800. Only table arm 4 reaches the
  explicit R8B read there. Modes 1, 2 and 3 use division, the 0x38b54b0
  helper and the 0x38b5300 helper respectively.

## Interpretation and limits

Using the earlier margin names, positive maintenance headroom selects
initial margin twice. Zero already selects backstop twice, as does a
negative value. The opaque option byte is forwarded but has no explicit
cap use in these arms. This is conditional on reaching the calls. The
analysis assumes normal returns, ABI preservation, stable frame slots and
no indirect aliases to private spills. It follows direct branches with
fallthrough at calls and the five dispatch offsets. It does not prove
dynamic path feasibility, hidden helper inputs, units, all callers or
whole-function identity. The earlier fold compiler excerpt still differs
at 55/626 bytes without masks, including the four bytes at offset 588
whose literal placement [remains conditional](../RE-007-i3916-risk-rebuild-available-operands/README.md).
No target operands were applied to compiler output.

## Evidence

Change types: non-ui

Proof of change: Only this packet adds the verifier, raw log, explanation
and manifest. Run from the repository root with the authenticated artifact
and FDE index. No compilation or captured execution. The five in-memory
controls change the signed selector, saved slot, ring restore, aggregate
reload and cap source after digest verification. Each must fail for its
specified reason. The five sign examples illustrate the decoded relation.

Test results: Replay and compare the output, then check the manifest.
Initial replay encountered a second CIE format (zPLR alongside zR).
Both use pcrel sdata4. A first spill control changed the reload and was
caught by instruction comparison. Changing the store instead exercises
the reaching-definition check. An initial base refresh check timed out
during packet verification. Repository checks are reported with submission.

Runtime logs: [offline.txt](offline.txt) contains the digest, tool versions,
raw instruction excerpts, slot bindings, boundary examples and rejections.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-nested-risk-076-proof
python3 "$p/verify.py" > work/076-replay.txt
cmp "$p/offline.txt" work/076-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next step is to bind the adjusted amount reaching RBX across the
proportional and overflow paths separately.
