# RE-007 #3916 · Node #115 risk summary boundary

Risk, nested-risk-056. Static offline evidence on Linux x86-64 hl-node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `35e1f98ed210f6f29a098700b47c42a10d8479a0`. All addresses below are
hex ELF VAs. Which summary quantity controls the first test in two more
five-way selectors, and can they share one context layout?

## Observations

The dependency-free opaque child in src/node115-risk-ntl-value-readers
is a build probe. Its black-box bodies provide no production semantics.
The [reader comparison](../RE-007-node115-risk-ntl-value-readers/README.md)
supplies the independent object excerpt and relocation record. At 4479470
59/277 bytes differ, all within 60 relocation bytes. Its opaque::user_summary
GOTPCREL field at +82 corresponds to call 44794c0 through 64e6d20.
ELF RELATIVE resolves that slot to 3beb980. The reader clears EDX.

Two other chains use that same slot with EDX=1 and ECX=1. Neither dispatcher
nor selector has a window starting there in the base byte catalogue.
The five initial assignment addresses already have rows. Seed list empty.

| Selector | First call | Dispatcher | Tag table | Context pointer/count offsets | Summary call |
|---|---|---|---|---|---|
|5b36e50|5b36f05|5575680|926ba8|7c8 / 7d0|5575732|
|5b36980|5b36a35|5575f60|926bbc|1338 / 1340|5576012|

Each selector passes R13 as context and R14 as key. A nonzero RAX skips
all remaining calls in the sequence, including when negative. Zero advances
to tag 1. The signed jump tables put tag 0 at dispatcher +2b. A zero count
returns zero. Otherwise the loop copies 20 key bytes and calls 4716be0 on
row+60 with default 64fda80. The summary receives the selected state,
row+148 in R9 and row on the stack. The caller converts signed output
word zero to double and multiplies by row+4e0. It never subtracts word one.
Both ordinary and saturating addition paths advance by 510. Overflow
reports kind zero through 64e4ea8 with Location 64aa3b0, a separate copy
of the peer's 644d660 with identical path, line 834 and column 1.

The [fold](../RE-007-node115-margin-folds/README.md) saves EDX in R15D.
At 3bebb13 a true low byte bypasses the position tag filter. State+48
seeds the sum. Position result +8 contributes to the first output word.
CL and R8B pass via stack +1c/+18 to 3bebbaf through 64e95d8.
The [position helper](../RE-007-node115-position-summary/README.md)
dispatches index 1 to 448b847. No reachable instruction there reads R8,
whereas index 4 reaches 448b86d. Thus no specific cap byte is implied by
these calls. Inference from the paired paths and existing helper evidence
is an all-position valuation test across clearinghouses. Context type names
and business ownership remain unknown.

## Comparison and limits

The [existing dispatcher](../RE-001-i3914-l1-shared-ownership-dispatch-tags/README.md)
at 2c32960 is the independent peer. Against it, 5575680 and 5575f60 differ
in 272 and 249 of 2269 raw bytes. Restricting the CFG to tag 0, following
both conditional successors and stopping at return or the MIN panic call,
gives 139 instructions / 666 bytes each. Differences are 76 RIP-relative
and 4 direct-call bytes for the first, 59 RIP-relative, 3 direct-call and
4 context displacement bytes for the second. No byte edits or masks.
The verifier compares field destinations, table offsets and Location content.
Sharing the first layout with the second would read the wrong vector.

These are candidate caller bindings for coordination only. No Rust built,
new membership, byte credit or gate requested. Verification uses the TSV
to locate actual pcrel FDE records and checks ranges against the ELF.
Calls are treated as boundaries. No exhaustive incoming edge search,
unwind cleanup proof, helper rebuild, runtime or whole-function equivalence.
Other tags remain open, including why dispatcher +58d calls 5b89cf0
instead of the peer's 23659e0.

## Replay and checks

From repository root with the indexed target and Python 3, Capstone 5.0.7
and pyelftools 0.32. Only this README, verify.py, its raw offline.txt
and MANIFEST.sha256 are added. Three private input mutations redirect the
slot, select an adjacent vector field and read word one. Each must fail
its own operand check after digest validation.

```sh
p=research/work-items/RE-007-node115-nested-risk-056-proof
python3 "$p/verify.py" > work/056-replay.txt
cmp "$p/offline.txt" work/056-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Preflight ran make doctor and make verify. Initial verification on earlier
main failed on the exchange perp_trade_limits.rs packet hash. An intermediate
retry timed out. Refreshed verification passed (16109 manifests) before
this packet was sealed. No baseline repair. Full suite and integration
checks remain with the reviewer.
