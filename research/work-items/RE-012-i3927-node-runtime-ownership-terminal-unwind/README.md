# RE-012 #3927: terminal-state ownership across both listener bind polls

Component: node-runtime. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `acb136ff97338841ed8e96591b153d26ec916bd1`.
Reviewed origin/main: `a3b36188d87ce1d2586de20425b261b58850664f`.
Static evidence only; no captured code, services or network operations executed.

## Resolved question

Which nested coroutine owns each terminal-state diagnostic, and which resources
can its exception path actually release? The prior bind-unwind packet recovered
cleanup helpers and LSDA edges but left indirect dispatch unresolved. The older
retry-state packet already recovered A's five tables. This packet does not claim
those tables as new: it binds **both copies' terminal entries to source Locations,
diagnostic helper ABI, LSDA ownership, and state-constrained cleanup paths**.

All addresses are linked ELF VAs; ends are exclusive. Actual FDEs delimit A
`0x2a64130..0x2a64bd7` (2727 bytes) and B
`0x2b905a0..0x2b91042` (2722 bytes). Ten tables contain 42 signed-relative
entries / 168 data bytes. Complete FDE decoding checks their instruction starts.

| Future byte | Source Location (both copies) | A / B cleanup landing |
| --- | --- | --- |
| +0x195 | node/src/node_port.rs 32:63 | none / none |
| +0x188 | net_utils/src/async_sleep_retry.rs 30:44 | 0x2a645d1 / 0x2b90a3a |
| +0xca | net_utils/src/async_sleep_retry.rs 41:62 | 0x2a645a0 / 0x2b90a06 |
| +0x158 | net_utils/src/tcp/tcp_listener.rs 11:57 | 0x2a6459b / 0x2b90a01 |
| +0x150 | Tokio net/tcp/listener.rs 102:81 | 0x2a6456c / 0x2b909d2 |

Every state-1 entry calls `0x1681e60`; every state-2 entry calls
`0x1681e80`. Their complete 25-byte FDEs forward incoming RDI (Location)
to RDX and pass a literal pointer/length in RDI/RSI through RELATIVE slot
`0x64df6b8` to `0x1680e80`. The respective messages explicitly say
“resumed after completion” and “resumed after panicking.” Each Location's
file pointer is independently relocation-bound and its length/line/column
read from the ELF. Exact literals, instruction bytes and addresses are retained
in raw.txt and records.json. The absolute Tokio path is a captured binary
literal, not a path read from this machine.

## New ownership result

The selected outer state-3 entries lead straight into the next dispatch.
Replay follows those actual instruction prefixes, deriving register aliases
and stack spills rather than assigning aliases from source names. Terminal
tags 1/2 then constrain the cleanup branches:

* +0x195 diagnostics have no local landing pad (LSDA landing 0).
* +0x188 diagnostics reach a guard testing that same byte against 3.
  Since the selected value is 1/2, the retry drop at 0x2ab0370 or 0x2c96930
  is skipped. Only outer +0x195 is poisoned before the resume call.
* +0xca diagnostics call the retry drop, then poison +0x188 and +0x195.
  This packet does not reconstruct the internals of that retry drop.
* +0x158 diagnostics call the operation drop, conditionally release retained
  diagnostic storage, clear +0xc9 and poison +0xca using the combined word
  store 0x0200, then call the retry drop and poison +0x188/+0x195.
* +0x150 diagnostics test this selected byte against 3. Values 1/2 skip the
  direct error-drop calls 0x2ab0780 / 0x2c96c90. They poison +0x158 before
  joining the preceding cleanup chain.

The operation drops 0x2ac88f0 / 0x2cab610 receive future+0xd0. Their first
guard reads argument+0x88 = future+0x158. This is already 1/2 on every
retained terminal path, so the checked branch goes directly to RET.
Consequently these operation-drop calls cannot reach their error-release tail.
This conclusion uses the helper's real guard and RET, not its inferred name.

Each of the 32 cases (two polls × four nested levels × two terminal tags ×
two retained-string flags) is traversed statically. Unknown capacity predicates
split conservatively, producing 44 paths; these are not 44 proven feasible
runtime executions. All end at the checked call to 0x63f0a50 after an outer
state-2 write. No diagnostic path is credited as a normal successful poll return.

Secondary exception edges are also retained: operation/retry cleanup calls
have action index 1 and land at calls through slot 0x64df4c0 to 0x1680cab.
The two allocator calls have no local cleanup landing (A has no matching row;
B has a row with landing 0). This preserves the difference rather than
inventing identical exception tables. Exception action/type interpretation and
the ultimate sink implementations remain outside the claim.

## Replay and checks

Run from repository root with Python 3.12.3, Capstone 5.0.7 and pyelftools.
The existing pinned reader in the prior bind-unwind packet supplies ELF/FDE,
LSDA and relocation parsing; its source hash is recorded. No compiler or
Cargo build is required. New code is MIT, independently authored from static
instruction observations.

```sh
p=research/work-items/RE-012-i3927-node-runtime-ownership-terminal-unwind
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make doctor verify >work/worker11-followup/doctor-verify-final.log 2>&1
make reproduce >work/worker11-followup/reproduce.log 2>&1
```

Only --write refreshes this packet's records. raw.txt is a compact original
instruction/table/Location export, not a whole-binary dump. records.json
contains table data, dispatch-prefix witnesses, local path PCs, writes,
call bindings, helper bytes, actual FDE identities and full-body hashes.

The 94 controls operate after authenticating the original ELF:
20 swaps to the opposite *valid* terminal entry; 10 Location line mutations;
8 landing redirects; 4 helper-slot redirects; 2 poison-value mutations;
42 table targets shifted inside instructions; 4 tag-guard changes;
2 stack-alias spill changes; 2 truncated FDE extents.
They must fail semantic/structural checks, not merely the artifact hash.
Validation output is in validation.txt. No byte normalization or compiled Rust
comparison is performed; code-equivalence credit is zero.

## Assumptions, scope and remaining gaps

The analyzed state values are compiler-generated coroutine discriminants, not
an arbitrary-input interface. Four-entry domains (five for +0xca) agree with
the adjacent table starts and previously recovered A state map. There is no
bounds check at these indirect jumps; no claim covers other byte values.
Scope is the terminal branch of a valid nested resume chain, not every
possible initialization, suspension or memory-alias history.

Local normal cleanup edges assume helpers return normally and preserve the
callee-saved registers. Their secondary exceptional edges are recorded
separately. The abstract traversal does not execute instructions, simulate
an OS, resolve virtual callees, prove allocator semantics, or prove all
callee memory effects. Retained capacity is deliberately unknown: the
sentinel/zero versus signed-capacity difference is not declared equivalent.

Overlap review consulted the prior bind-unwind, retry-state, listener-retry,
listen-bind-delay, consensus-listener-port and Tokio retry-cancel packets,
plus the seed catalogue and fp-node-runtime registry. The registry still
records 2550-byte Rust candidates against these 2727/2722-byte targets.
This packet does not alter those unmatched extents, existing evidence,
registries, source, generated files or gates. Full-suite/catalogue validation
belongs to the coordinator. Next substantive question: recover the source
graph/build conditions producing the full poll and its unwind layout while
preserving these five distinct coroutine ownership boundaries.
