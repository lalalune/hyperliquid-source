# RE-010 #3924 • Inner router frame layout and withdrawal fold

Component action-dispatch, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static observation and independent Rust comparison. No gate, registry or
byte-credit change. The parent rebuild and its sibling packets are unchanged.

## Replay from the repository root

```sh
q=research/work-items/RE-010-node115-dispatch-switches/frame-layout
python3 "$q/variants.py" > "$q/offline.log"
python3 "$q/lifetime_probe.py" > "$q/lifetime.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

rustc 1.95.0, edition 2021, opt-level 3, overflow checks (the parent
`verify.FLAGS`), Capstone 5.0.7; the lifetime probe also needs llc from LLVM 22. The script copies
`src/action-dispatch/src/dispatch.rs` into a temporary directory under
`work/`, applies each transform cumulatively (every anchor must occur
exactly once), builds the parent `slots.rs`/`roots.rs` harness and runs its
Rust tests at every step. It reads the target only through the parent
digest check. `variants.json` keeps every unequal hunk for both routers.

## Question

The parent packet left the direct router `[0x2bdbaa0,0x2bdcb65)` and the
timed router `[0x55f99b0,0x55faa79)` unmatched (4,173/4,293 and
4,177/4,297 bytes). Which source differences account for the residue?

## Observations

Instruction comparison masks only RIP-relative memory operands and direct
call/branch targets;
all other operands, including every stack displacement, are compared as
text. This is a shape measure, not byte credit.

| Step (cumulative) | Direct bytes | Shape-equal / 1,010 | Timed bytes | Shape-equal / 1,013 | Frame |
|---|---:|---:|---:|---:|---|
| baseline | 4,173 | 971 | 4,177 | 974 | 0x128 |
| CUserModify key by value into an inlined helper | 4,161 | 976 | 4,165 | 979 | 0x118 |
| plus three owned-key fold arms through helpers | 4,179 | 991 | 4,183 | 994 | 0x118 |
| plus CWithdraw explicit `match` | 4,317 | 994 | 4,321 | 997 | 0x198 |

* Baseline: `let user = *u` in arm 63 loses its lifetime markers in LLVM
  IR, so stack colouring keeps a separate 20-byte slot (`[rsp+0x110]`) where
  the target reuses `[rsp]` (`0x2bdc1f8`, `0x2bdcb1b`). Passing `*u` by value
  into an inlined helper gives `sub rsp, 0x118` and both target operands.
* The target places the 20-byte key copy for arms ValidatorSignWithdrawal,
  VoteEthFinalizedWithdrawal and Bole at `[rsp+0xf0]`
  (`0x2bdbd5a`, `0x2bdc2fd`, `0x2bdc8c6`); the rebuild reused the reply
  buffer at `[rsp+0x70]`. Routing these three by-value calls through inlined
  helpers reproduces all three placements and the timer slots (end
  `[rsp+0x108]`, start copy `[rsp+0xf0]`). After this step every
  non-relocated, non-branch operand in both routers agrees with the target;
  three hunks remain per router (timed: `0x55f9cc9`, `0x55fa29e`). They are the CWithdraw fold duplicate
  (`0x2bdc3a2..0x2bdc40d`), the SendToEvmWithData check
  `cmp; jne 0x2bdc8ee` at `0x2bdbdcd`, and the rebuild-only
  `mov byte [rsp+0x70], 0xf` on the 0x92 path (the target jumps to the
  shared `mov al, 0xf` at `0x2bdc948`).
* Matching the CWithdraw result explicitly (`Ok(()) => fold(Ok(()))`,
  `Err(e) => fold(Err(e))`) reproduces the target control flow of that arm:
  `cmp; je` to the Noop store block `0x2bdbb2f`, an inline 112-byte copy and
  a constant 0xf store. The callee-result alloca then has no lifetime markers
  in the IR, so it gets its own 112-byte slot at `[rsp+0x120]` and the frame
  grows to 0x198. Nine further operand hunks per router follow from that slot.
* The central switch body is byte-identical to the baseline at every step,
  and the parent Rust cases pass at every step.

## LLVM IR lifetime probe

lifetime_probe.py builds the cumulative withdraw_match source to LLVM IR with
the same flags, inserts lifetime markers for the 112-byte alloca that
receives the cwithdraw result in both routers, and lowers the IR with llc
from LLVM 22.1 (the LLVM major of rustc 1.95.0; -O3, PIC, function
sections). lifetime.json keeps every remaining hunk.

| Probe | Direct bytes | Shape-equal / 1,010 | Hunks | Timed bytes | Shape-equal / 1,013 | Hunks | Frame |
|---|---:|---:|---:|---:|---:|---:|---|
| none (unpatched IR) | 4,317 | 994 | 12 | 4,321 | 997 | 12 | 0x198 |
| lifetime.start before the call only | 4,291 | 1,002 | 6 | 4,295 | 1,005 | 6 | 0x128 |
| start before the call, end at the router join | 4,286 | 1,008 | 2 | 4,290 | 1,011 | 2 | 0x118 |
| same, plus Disabled fold joined to the send tag phi | 4,281 | 1,008 | 1 | 4,285 | 1,011 | 1 | 0x118 |
| raw pipeline, no change | 4,312 | 994 | 11 | 4,316 | 997 | 11 | 0x198 |
| raw, CWithdraw start before call, end at router join | 4,286 | 1,008 | 2 | 4,290 | 1,011 | 2 | 0x118 |
| raw, plus send result end moved to the if/else join | 4,281 | 1,008 | 1 | 4,285 | 1,011 | 1 | 0x118 |

* The unpatched probe reproduces the rustc build of the same step exactly
  (same sizes, frame and 12 hunks), so separate lowering with llc does not
  change the result.
* With start before the call and end at the first block where all arms of
  the delegate match join, the whole CWithdraw arm matches the target in
  both routers with exact stack operands (cmp/je to 0x2bdbb2f, the inline
  copy from [rsp], constant 0xf store, amount-error stores), and so do frame
  0x118 and the timer slots. Two hunks per router remain: the
  SendToEvmWithData cmp/jne duplicate and the rebuild-only 0x92 store.
* The fourth probe also removes the tag store of the Disabled fold and
  branches it into the reply-tag phi of the SendToEvmWithData fold (incoming
  value 15). The 0x92 path then matches the target in both routers: it stores
  0x92 at [rsp+0x80] and jumps to the shared mov al, 0xf (0x2bdcae8 to
  0x2bdc948). One hunk per router remains, the duplicated
  cmp word [rsp], 0x1a2 / jne 0x2bdc8ee after the send call (0x2bdbdcd,
  12 bytes). The rebuild jumps into the shared mov al, 0xe / cmp / je block
  instead.
* The raw rows use a second pipeline: unoptimized rustc IR
  (-Cno-prepopulate-passes), then opt -O3 and llc from LLVM 22, with only
  lifetime markers moved. Unpatched, this pipeline is 5 bytes and one hunk
  away from the rustc build of the same source, so it is weaker evidence than
  the first four rows. It gives the same two results without the phi rewrite.
  Moving the lifetime.end of the SendToEvmWithData result from the
  then-block to the join of the send_enabled if/else is enough for the 0x92
  path. LLVM then sinks the Disabled tag store into the send fold phi. So
  the send result probably lives until the end of the whole if/else in the
  original (inference).
* Two more hand-patched variants did not remove that hunk (run outside the
  script, not recorded in lifetime.json): an inverted icmp/br on the send
  result, and branch weights making the Disabled path cold (2000:1, 64:1,
  8:1), which only moves the Disabled block to the function end.
* Start-only is not enough. The temporary then stays live to the function
  exit and pushes the exit timer slots from [rsp+0xf0] to [rsp+0x118].
* rustc MIR shows why the source forms tried so far fail. With GVN (on by
  default) the Err(e) arm is rewritten to reuse the scrutinee local, and
  its StorageLive/StorageDead are deleted, so no markers reach LLVM. With
  -Zmir-enable-passes=-GVN the markers survive, but StorageDead sits at the
  two-way Ok/Err join of the then-block. LLVM then sinks the tag store into
  a phi there, and SROA splits the error copy (2-byte tag plus 110 bytes).
  The target shows neither effect.

## Inferences (not established)

The helper shapes are consistent with the original arms passing an owned
key into a separately written, inlined function. Names, parameter order and
helper boundaries are not observable. The withdrawal result is probably
matched explicitly in the original; the exact form that keeps the result in
`[rsp]` is unknown. The IR probe narrows it to a form whose result local keeps
its lifetime start and whose end is not at a two-way join (inference, not
a source rebuild). Rejected forms (all built, none closer): folding over a
merged `Result`, closure or `?` returns, `r @ Err(_)`, `if let`, `map_or_else`,
inlined/always-inlined helpers, inverted conditions, cold or out-of-line
error constructors, a direct `Reply::Err` constructor, edition 2024 and a
`Drop` error type; and in this run a match guard arm, `.err()`/`.ok()`
adaptors, mapping Ok to a different payload, `let`-bound or by-reference
scrutinees, and three other stand-in `Error` layouts.

## Limits and next step

No router is byte-equal; extents still differ, so the registry keeps
`extent-mismatch` and no aligned or normalized credit is claimed.
`src/action-dispatch/src/dispatch.rs` is not modified, because the sibling
`result-flow` and `return-flow` packets pin Rust offsets of the current
build. Next: find source forms that give the probed IR (CWithdraw result markers
from the call to the router join; Disabled fold sharing the send fold tag
phi), and the cause of the remaining SendToEvmWithData check
duplication; apply the full set to `dispatch.rs` only together with a
refresh of the parent and sibling packets.
