# RE-010 · #3912 · VoteGlobal execution dispatch

The action-wire question is which execution paths correspond to each VoteGlobalAction
wire label, and which state changes can be established before an opaque handler.
This packet covers Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The reference checkout was 7f21f18d2f99514a8d8d5c84635931ecb883bada.
The Rust is independently written. Its only dependency is the repository's MIT
action-wire crate, including its existing transitive dependencies in Cargo.lock.

## Reproduce

Run from the repository root with hydrated artifacts/node/115/hl-node.
The release probe runs twice with separate build directories, one build job,
the existing lockfile, no network, and default release flags. These commands
execute only the rebuilt Rust and local analysis tools. The captured ELF is
read as data. The log records Python 3.12.3, GNU objdump 2.42, rustc and Cargo
1.95.0 on Linux x86-64 and the input and output digests.

~~~sh
d=research/work-items/RE-010-i3912-voteexec-dispatch
sha256sum -c "$d/MANIFEST.sha256"
bash "$d/replay.sh"
# To replay the static comparison alone
python3 "$d/verify.py"
~~~

For deliberate regeneration, save the probe's stdout as probe.tsv and run
verify.py --write. Regular replay compares all files without rewriting them.
On hosts without GNU objdump the Python test suite skips the disassembly
cross-checks. The full replay above requires GNU objdump. No checks were skipped
in offline.log.

## Observations from the ELF

All addresses are hexadecimal link-time VAs. End addresses are exclusive.
Each extent comes from an actual FDE. The static decoder checks the bytes and
instruction coverage of each whole extent before walking any edges.

| Executor | End | Bytes | First i32 table | Instructions | Ordinary calls | Cleanup calls |
|---|---|---:|---|---:|---:|---:|
| 28cd7a0 | 28d8ac4 | 45,860 | 5fc024 | 8,407 | 380 | 101 |
| 538cd30 | 5397b4d | 44,573 | 92246c | 8,182 | 377 | 101 |
| 5397b50 | 53a296d | 44,573 | 9226b4 | 8,182 | 377 | 101 |

The machine receives an output pointer in rdi, a vote in rsi and state in rdx.
The word at vote+0 selects the outer branch. The code subtracts 20 and selects
slot 77 on unsigned borrow, otherwise the difference. Each of 114 offsets is
relative to its own table base. Four entries make a second switch, giving
142 distinct terminal entries per executor. No terminal path reaches another
terminal entry in the same frame. Several share tails after entry.

| Child | Start index in the 146-entry region | Length | Index operation |
|---|---:|---:|---|
| mmm | 114 | 4 | Word at vote+8 |
| kkk | 118 | 4 | Word at vote+8 |
| DD | 122 | 18 | Original word minus 2, fallback 1 on borrow |
| BB | 140 | 6 | Child 2 through payload 2^63 inclusive, otherwise payload minus 2^63 minus one |

DD.r therefore includes words 0, 1 and 3. A malformed word 97 would request
DD index 95. The Rust API rejects this and out-of-range payload indices.
These are safe input boundaries in the reconstruction. The switch code assumes
a valid in-memory enum. It does not establish rejection by a native wire parser.

Three independent copies of each label array agree on bytes and lengths through
R_X86_64_RELATIVE pointers. The outer writer at 28ebdf0 loads the corresponding
literal, length and ordinal. Following three E8 edges from each nested arm
reaches the DD writer at 28e3f50, BB at 28da630, and the common kkk/mmm writer
at 28dc0f0. The four writer tables and every case's literal and call site are
in records.json. This ties the indices to their case-sensitive short names.
The code scans the full .text for E8/E9 references to the executors and checks
each candidate against its enclosing FDE disassembly. It finds 12 direct calls,
including three ttt self-calls, and no RELATIVE targets at these starts. External
callers begin at 2913750, 2bf00f0, 50d3f40, 54cd440, 50d3530 and 54ccef0.
Computed callers outside that search remain possible.

### Ownership inference and overlap

The three rows in RE-010-node115-action-wire-owned-inventory/candidates.tsv
are mixed-source. RE-001-node115-function-owners/double-claims.tsv records open
overlap with orderbook, staking and exchange and a dex-registry lead. Each
executor has three clearinghouses.rs locations and one each for perp_dex.rs,
impl_ntl.rs, impl_wei.rs, spot_meta.rs and vote_global.rs. The BB.L leaf alone
loads l1/src/action/vote_global.rs line 1504 column 40 at 28d4683, 5393742 or
539e562 before calling 4524e40 with argument 3. The nested switches, state
writes and preset recursion across unrelated business domains support an
outer VoteGlobal apply function in action-wire. Domain-specific handlers can
be separately owned. This is an attribution inference. No ownership registry
or gate changes are requested. The previously studied height setters are
validation references only and receive no additional window credit.

### Call and exception evidence

* routes.tsv contains all 438 raw i32 entries, destinations, typed case counts,
  all reachable normal call sites and the first call on each possible path.
* calls.tsv records the instruction bytes and destination or dynamic expression
  for all 1,437 sites, including 807 E8 and 615 RIP-indirect calls. Nine register
  calls have dominating GOT loads, for memcpy on ttt, 3c3f5a0 on T and
  4472ba0 on j. These bindings assume the observed registers retain their
  callee-saved values. Six unresolved [rax+0x20] calls all belong to EE.
* lsda.tsv gives all 582 call-site ranges decoded from the three LSDAs.
  Each nonzero landing pad is walked independently. The normal walk ends
  at ret, ud2, indirect switches and the identified non-returning targets
  1680c10, 1680c30, 1680cab and 63f0a50 (_Unwind_Resume). We keep both
  successors of conditional branches. Call sets can include infeasible paths.
  Cleanup roots are reported separately from ordinary users. The 18 remaining
  instructions are three alignment instructions and five instructions per
  frame consisting of four jumps to a single ud2. No call is unclassified.
* records.json binds FDE/LSDA and table hashes, writer edges, source locations,
  incoming calls and 212 operand witnesses per executor to the image digest.

## Rust projection and comparison

dispatch.rs exposes typed selection and an ordered log of visible writes and
handler requests. The two compact executors agree on fields covered here.
In the third executor the observed top-level offsets at or above 0x7c0 move
by 0xb70. Pointed-to rows retain their own offsets. The comparison checks
these operands in each frame and the helpers in the corresponding copies.
The probe consumes the compact and named payload columns of the existing
RE-005-node115-global-votes/records.tsv fixtures, checks equal decoded values
and compares typed selection against the raw selector computation. Its other
state is synthetic. The Python side checks the case order, calculates the
expected effects independently from the original fixture construction and
the recovered operations, and verifies all projected branches' reachable
helper sets. These are static, case-based comparisons with the recovered
semantics. They do not compare execution traces from the captured node.

| Check | Result |
|---|---:|
| Distinct valid synthetic selector words | 133 |
| Typed compact and named records paired | 572 / 572 |
| Terminal entries selected per executor | 142 / 142 |
| Leaves with an effect projection | 74 / 142 |
| Call-free leaves covered | 48 / 48 |
| Additional leaves with helper requests | 26 |
| Case pairs with effect comparisons in both layouts | 273 / 572 |
| Terminal entries still delegated | 68 |

The projection retains the observed 0x1a2 success convention as Ok, the first
meaningful rejection detail when present, and the order of partial writes.
It omits inactive optional payload bytes, incidental padding, extended error
objects, allocation, logging, object drops and the internals of requested
helpers. Division by zero and missing rows have local stop markers. These do
not assign a native error code. Specific findings include the following.

* A quantity at or above 0xccccccccccccccc produces 0x154 on guarded branches.
  DD.rl, N and UU can retain earlier updates when a later field fails. Q reports
  the excessive value while nnn reports the present discriminant. qqq checks
  n before m. The final UU byte 2 skips the flag update.
* bb and gg cap at 172,800 seconds then divide 31,536,000,000 by milliseconds.
  cc rejects values outside 1 through 172,800. ooo requires a divisor of 10,000.
  m consults row zero before checking quantity, q reverses that order and
  jj rejects values over 50 first. The e lower bound is 6,000,000,000.
* A, C, D, Z, M and aa select an insertion on true. M insertion also calls
  two address handlers. yy and hh remove on true. The hh fixed-key predicate
  compares 20-byte keys, accepting just the values from 0x0800 to 0x0814.
  The comparison checks both branch polarities and reconstructs the 21 keys
  from 4200a50. YY removes one vote or resets the map on absence.
* The two t subcases of kkk and mmm clear a byte before invoking different
  sweeps. G tests any prior freeze before the inclusive height window.
  On chain 3, ttt constructs uu with io and 50,000, then fff.C with
  150,000,000,000,000 and 300,000,000,000,000. The loop discards a rejected
  child result and continues. Its empty path has no child effects.

## Limits and next question

Both fresh release builds produced byte-identical probes and outputs. Eight
Rust tests cover boundaries and ordered effects. Six Python tests include
duplicate table offsets, wrong route indices, a changed helper, a reversed
set branch, a missing store and corrupted saved outputs. See offline.log.
None of the 135,006 executor bytes is submitted as a source match. No mask,
normalization credit, full Rust ABI, helper or whole-ELF equivalence is claimed.
The 68 delegated routes retain verified static dispatch and call edges only.

The next bounded question is which receiver and concrete implementations supply
the two EE calls through slot +0x20 in each executor.
