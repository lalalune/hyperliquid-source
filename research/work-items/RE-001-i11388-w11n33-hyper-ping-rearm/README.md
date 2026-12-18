# RE-001 #11388 / #3929: hyper-fork ping timer rearm helper

New independent MIT Rust recovery of the complete wrapper at ELF VA
`0x2e84d00..0x2e84da2`, in the incomplete EVM networking dependency
`hyper-fork`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: coordinator `d448906aa` on branch `codex/next-eleven-33`.
Only this new packet is changed; no registry, milestones, or numerical credit.

## Scope and novelty

The private-fork provenance record supplies a lead to `src/proto/h2/ping.rs:398:27`.
The address was absent from the current byte-window registries and from existing
work-item Markdown/Rust/Python implementations when selected. Census references
are not prior implementations. No prior worker packet is repeated. This is a
shared HTTP/2 dependency helper, not a claim that its code is first-party EVM
logic or that the fork is complete. No upstream source was copied or downloaded.

## Observations from raw target data

`raw.json` retains all 162 bytes, relative relocations and the standard-library
panic location. `target.asm` is the complete objdump disassembly. The single FDE
agrees with the extent, and the decoded CFG has only internal conditional/direct
branches, a return, two nonreturning panic calls and one external tail transfer.
The boundary claim uses all these facts, not the FDE alone. Focused callers at
`0x2e8311c` and `0x2e83400` are retained in `caller.asm` and verified by replay.
Both derive the byte argument from an unsigned comparison with 3.

The state pointer is RDI, caller flag is SIL, activity pointer is RDX. Observed
state fields: duration seconds +0, duration nanoseconds +8, timer pointer +32,
allow flag +40, phase byte +41. Observed activity fields: a nanosecond/sentinel
word +24, last-read seconds +48 and last-read nanoseconds +56. Other fields are
opaque. The original Rust type names, enum declaration and full object extent
are not recovered. These layouts are independently declared only to supply the
observed fields with their target offsets.

- Phase 0 returns unchanged if caller flag is nonzero and allow flag is zero.
- Phase 1 returns unchanged. All other raw phase bytes return unchanged unless
  activity +24 equals 1,000,000,000.
- On the remaining paths, phase becomes 1 **before** validating last-read time.
- Last-read nanos equal to 1,000,000,000 causes the exact panic message
  `keep_alive expects last_read_at` (31 bytes). Location relocation at
  `0x645ad48` resolves to `z_forks/hyper-fork/src/proto/h2/ping.rs`, line 398,
  column 27.
- Otherwise add unsigned duration seconds to signed instant seconds, with
  overflow rejection. The `seto`, `sets`, XOR sequence implements this mixed
  signed/unsigned check. Add nanoseconds as a 32-bit quantity; if the result is
  at least one billion, subtract one billion and increment seconds with a second
  overflow check. Overflow uses `overflow when adding duration to instant`
  (40 bytes), std/time.rs:429:33. The duration and instant normal invariant is
  nanoseconds below one billion; out-of-invariant raw-word tests are separate.
- Success tail-transfers timer pointer, seconds and nanos through GOT slot
  `0x64e0840`, whose RELATIVE addend is `0x5cf1fc0`. Both panics use slot
  `0x64df770`, addend `0x1680bd0`.

## Implementation and actual comparison

`helper.rs` independently reconstructs every wrapper branch and its external
call arguments. `rearm`, `TimerState`, `Activity`, `reset_timer`, and `fail` are
inferred names. Timer reset behavior and the panic runtime are external contract
boundaries, not recovered here. The test driver substitutes a recording callback
and a panic recorder. Unwinding from these test panics is a harness device; the
wrapper has no cleanup path or owned locals.

Pinned build: rustc +1.95.0, edition 2021, opt-level 3, panic=abort, library object;
no dependencies, Cargo graph, assembly or binary transplantation. Exact commands
are in `replay.py`. Two object builds are identical. `candidate.asm` and
`comparison.json` retain the full candidate and actual full-extent comparison.
The candidate also has 162 bytes but is **not raw-equal and not relocation-
normalized equal**. Only seven four-byte RIP-relative displacement fields are
masked, at offsets 108, 115, 122, 133, 140, 147 and 158. Each corresponds to an
actual candidate relocation and a target RIP operand; external symbol roles are
checked separately. No instruction, branch, threshold or register is masked.

The entry gate uses an earlier RDX-to-RAX move, CL instead of EAX and rearranged
branches. Their predicates are the same partitions listed above. From offset
0x30 onward the only nonrelocation differences are the nanos comparison:
target `cmp edx,1000000000; jb` versus candidate
`cmp edx,999999999; jbe`. These are equivalent over unsigned 32-bit words.
The mixed-width seconds addition, carry overflow test, phase store, messages,
and outgoing register arguments are visible in the retained disassemblies.
These local comparisons do not establish whole-program or dynamic equivalence.

## Replay and controls

From the repository root, with no arguments:

```sh
python3 research/work-items/RE-001-i11388-w11n33-hyper-ping-rearm/replay.py
(cd research/work-items/RE-001-i11388-w11n33-hyper-ping-rearm && sha256sum -c MANIFEST.sha256)
```

The script locates its repository through its own path. It reads but never loads
or executes captured machine code. Only newly compiled independent Rust runs.
Temporary builds stay under this packet and are removed. Python, pyelftools,
Capstone, rustc and binutils versions are in `tools.txt`.

The oracle is derived from the observed branch partitions and unbounded integer
arithmetic, independently of the Rust checked arithmetic. It is not a target
runtime oracle. 11,902 cases cover all 256 raw phase bytes; zero/nonzero flags;
sentinel neighbors; zero/max duration seconds; i64 minimum/maximum and adjacent
seconds; nanos carry boundaries; missing-last-read priority over seconds overflow;
and 1,000 seeded combinations. Six additional raw nanos combinations exceed
normal Duration invariants and check the observed wrapping arithmetic only.
The harness checks that opaque state bytes, timer pointer, interval and allow
flag remain unchanged, and that reset is called at most once.

Results: 7,668 no-op returns, 3,155 reset calls, 315 missing-last-read panics,
764 arithmetic panics. All 162 single-byte body mutations plus truncation and
extension are rejected by the raw target comparator. These are integrity checks,
not behavioral evidence. Three separately compiled Rust mutants (wrong phase
gate, wrong carry boundary, omitted phase write) fail the behavioral fixture set.

## Verification, failures and limitations

`make doctor verify` passed before edits: analysis ready, exact rebuild not ready,
Ghidra unavailable, rustc 1.95 present. `make reproduce` passed; its raw output is
in `reproduce.log`. Final repository checks and replay output are retained in
`repository-checks.log`, `verification.log` and `offline.log`.
The broad `make test catalogue-check` invocation was terminated during the
3,200-script suite; it is incomplete, not a pass. `make catalogue-check` was
then run separately and failed on the existing byte-evidence digest for
`research/work-items/RE-007-i3916-risk-tier-by-leverage/records.json`.
That file is outside this packet and was not modified. The stopped test output
and catalogue failure are retained. Final `make doctor verify` passed.
During development the first comparison replay rejected tuple/list formatting
of mask spans; normalizing the report to JSON lists fixed it without changing
comparison masks or behavior. An exploratory FDE scan encountered pyelftools'
terminal ZERO record; replay explicitly excludes records without headers.

No captured execution, network access, cryptography or signing occurred.
Timer-reset callee internals, runtime panic implementation, enclosing ping state
machine, vtables, original ABI type identities and whole-ELF equivalence remain
open. The Rust model supplies the complete helper's local control flow under
these external contracts; it is not a recovered complete fork. A concrete next
question is the timer object's reset entry at `0x5cf1fc0` and its caller-visible
invariants, after checking that entry's existing coverage.
