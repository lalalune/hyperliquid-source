# RE-004 #3913: complete inclusive quantity-range adapter

Component: fees. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base: `a59094165b91ad3b28536dc0fabc27d3d849ce8c`.
Coordinator reference inspected: `refs/remotes/coordinator/w10` (`b659f4b9e`).
The checkout contained unrelated untracked work, so the existing branch and
that work were preserved. No networking or target execution occurred.

## New result and overlap

Independently authored MIT Rust `range.rs` recovers the complete adapter at
ELF VA **0x41cac80..0x41cad7e**, 254 bytes, conditional on opaque helper
contracts. Earlier fee-point-classifier evidence records this body as context;
no compiled recovery was found in the assigned checkout or coordinator
reference. The fee component implementation paths, catalogue and empty
seed-candidates record were inspected. The prior solvency-bridge no-argument
replay still passes unchanged, so no evidence drift repair was necessary.

The new finite symbolic CFG checker compares every instruction of this body
with the complete compiler candidate: **five paths, 68 target instructions,
70 compiler instructions**. All path predicates, helper call arguments,
56 captured bytes, empty-result writes and normal-return state agree.
This is a conditional static transfer proof, not runtime differential testing.

## Observations and contract

The actual FDE/CIE records authenticate the full extent. `observations.txt`
contains its compact original instruction/byte listing; `comparison.json`
retains FDE/CIE bytes and five direct caller edges from the fee solvency
validator through its bridge, driver, scale traversal and serial scale fold.
The immediate caller is `0x41c8938` in `0x41c8750`. Thus this allocation is
supported by calls, not just a fee-related name or catalogue ownership.

Input RSI is a range with first/last u64 at +0/+8 and exhaustion byte at +16;
RDX points to 56 capture bytes. Output is passed in RDI and returned in RAX.

| Branch | Observed behavior |
| --- | --- |
| first > last, or exhaustion byte nonzero | Write only the u64 tag 2 at output +0; do not invoke a helper |
| Otherwise last == u64::MAX | Call `0x44ec410` with output and stack words `[first, MAX, MAX]` |
| Otherwise | Form `count = (last + 1).saturating_sub(first)`, capture the origin and 56 bytes, obtain worker capacity, call `0x3ebfdb0` |

The ordinary call has registers `(output, count, 0, splits, 1, 0)` and stack
arguments `(count, consumer_pointer)`. The consumer contains a pointer to the
local first word followed by the exact 56 capture bytes. The two preceding
local words are 0 and count. `splits = max(available, count == MAX)`; the second
operand is 0 or 1. Available comes from registry +0x208. The worker pointer
comes from `0x5bbd780(false)`; a non-null worker uses its +0x110 registry cell,
otherwise the call through slot `0x64e4e70` supplies that cell.

Equality of endpoints remains nonempty. Exhaustion takes precedence over the
MAX-endpoint branch. In particular `[MAX, MAX]` uses the fallback, while
`[0, MAX-1]` uses the ordinary branch with count MAX and a minimum split of 1.
The routine does not itself classify fee points or construct diagnostics.
The helper names in the candidate are inferred role labels, not recovered
source identifiers. The fallback's internal traversal remains unproven here.

## Implementation and comparison

The standalone no_std Rust candidate has no Cargo graph or dependency and
introduces no crate. It models the observed fields explicitly. A MaybeUninit
frame is initialized field by field before the consumer is passed; it is never
converted wholesale into an initialized Rust value. The cold fallback hint
is a code-generation choice, not a recovered attribute. Early exploratory
ordinary struct initialization produced 257 bytes; the final explicit-frame
candidate produces **261 bytes versus 254 target bytes**. Exact identity is
not achieved, and there is no aligned-byte denominator or normalization mask.

Two sequential rustc 1.95.0 builds produce identical body bytes and relocation
records. `compiler.txt` retains the entire placed candidate. Four genuine
compiler relocations bind TLS, registry slot, traversal and fallback with
`S + A - P`; restoring those operands recovers the raw compiler bytes. Original
`.rela.dyn` evidence authenticates the registry slot's RELATIVE destination;
helper FDEs are retained. These explicit target bindings do not establish
independent helper source identity or helper implementation equivalence.
No target bytes or assembly are transplanted into the candidate.

`transfer.py` propagates symbolic fields and opaque capture bytes, forks each
conditional CFG edge, and requires all decoded instructions to be reached.
It rejects cycles and unsupported forms. At calls it uses explicit normal
return summaries, clobbers caller-saved registers, and preserves ABI saved
registers. It compares all five complete path summaries, verifies original
output-pointer return, stack restoration and saved-register restoration.
Different stack placement and instruction ordering are permitted only when
the resulting call-state expressions agree. No concrete target instruction
is run, and no executable memory, emulator or target process is created.

Twenty-two controls mutate original instructions or body extents, including
unsigned ordering/equality, exhaustion, maximum endpoint, output tag, origin,
four capture sources, TLS argument, offsets, maximum-count test, chunk size,
base argument, both traversal destinations, return pointer, truncation and
extension. A mutation passes rejection by yielding a different summary or
falling outside the supported transfer language; those two outcomes are not
claimed as equivalent semantic analyses. The independent compiler schedule
is the positive control. Ten separately stated arithmetic boundary cases
check the derived contract, including all three routes and split capacities
0, 1 and MAX. These arithmetic checks are not candidate execution tests.

## Reproduce and validation

From repository root, with installed rustc 1.95.0, Python, Capstone,
pyelftools and binutils:

```sh
python3 research/work-items/RE-004-i3913-fees-rebuild-inclusive-range/replay.py
sha256sum -c research/work-items/RE-004-i3913-fees-rebuild-inclusive-range/MANIFEST.sha256
make doctor verify > work/fees28-doctor-verify-final.log 2>&1
make reproduce > work/fees28-reproduce.log 2>&1
git diff --check
```

Replay requires no arguments, checks the full target digest, rebuilds twice
(one compiler at a time), checks full extents, resolves real relocations,
compares symbolic paths, applies corruption and arithmetic boundary controls,
and checks archived outputs against regenerated records. Transient objects
and path summaries go under `work/worker28/inclusive-range/`. Exact flags,
versions, hashes and results are retained in `comparison.json` and
`verification.txt`. No captured or candidate binary execution, network,
services, keys or shared registry changes occur. Full-suite/catalogue testing
remains with the coordinator.

## Assumptions and remaining gaps

The unsafe candidate requires valid Rust references, output storage, native
alignment and aliasing/lifetime rules; the machine code is not evidence of
safe behavior for invalid pointers. Helpers must respect their declared ABI,
return normally and not retain local pointers. Their writes and unwinding are
outside the transfer proof. Capture bytes remain uninterpreted; their source
Rust types and data ownership are not established here. The local origins,
counts and call transport are proven only under those premises. The checker
is deliberately scoped, not a general x86 verifier or memory-safety claim.

No gates change. Full-function byte identity, helper semantic closure,
parallel cancellation/scheduling and whole fee-solvency behavior remain open.
Next recover the MAX-endpoint fallback `0x44ec410` or the ordinary quantity
traversal, retaining these now-checked adapter call states as their boundary.
