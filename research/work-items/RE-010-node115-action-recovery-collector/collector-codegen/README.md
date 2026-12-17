# RE-005 #3912 Signed batch collector under nested cleanup failures

Action-wire, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 536c682db4e0302ca61a4ac26ace10508557472b. Static observation
and differential comparison of the existing independent Rust model.

## Reproduce

From root run
`bash research/work-items/RE-010-node115-action-recovery-collector/collector-codegen/test.sh`.
Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e), edition 2021,
opt-level 3, overflow checks enabled. Parent check.build runs two clean
object and library builds, each with 537 synthetic Rust cases. No Cargo
dependencies. Only the independently built test runs natively. The
evaluator reads the captured ELF as data. All inputs are synthetic.

## Evidence

The replay regenerates and checks ../records.json and ../rebuilt.hex
exactly, including full target bytes, per-body hashes, object offsets,
ELF VA FDEs, rustc symbol sizes and relocation records. First-party batch
[0x3713300,0x3713523) remains 529 source versus 547 target bytes.
The target saves the chain pointer at 0x371332d and hoists the vault
address at 0x3713345. The object keeps the chain pointer in r13 and
computes the address at +0x62. Rust core slice cleanup at
[0x36d1860,0x36d18e0) is the existing dependency match.

The earlier oracle predicted release order [0] for a recovery unwind
after appending error 0 to prefix [0,418] with a fault releasing slot 0.
Both streams give [0,2]. At 0x36d18a4 the cleanup guard enters the
remaining slice, skips success 418 at 0x36d18c9 (66813ba201), and
calls release again at 0x36d18d3 (e858950000). Resume transfers the
nested unwind to 0x37134e7. A second slice release failure goes directly
to 0x36d18da. In contrast a failing release of the pending item at
0x3713504 goes to 0x371351d without releasing the prefix. The packet
locally replaces the old expectation only after replaying the original
suite. The earlier negative result remains in result.log.

## Implementation and comparison

Both compiler bodies are decoded from separate in-memory object buffers
with all 14 relocation fields bound to the parent helper contracts.
No target instruction bytes fill the shorter body. Each stream uses its
own LSDA. Landing pads correspond by call-site order and action.
The release, recovery, panic and unwinder boundaries remain synthetic.
The panic literal matches. The object Location is collector.rs line 78
column 9, while the target is Rayon consumer.rs line 126 column 9.
Binding that argument models the target interface only.

## Results and limitations

result.log includes the ordered result digest and selected raw cases.
801/801 batch comparisons passed (531 prior plus 270 new), including
172 synthetic aborts. Compared reasons, call counts, release order,
landing pads and committed payload digests, with context and guard checks
on each side. All six pads were visited. The only unvisited instructions
were two alignment NOPs per destructor and the UD2 after each panic call.
Three additional compiler mutations were rejected. This does not establish
native panic runtime behavior or cryptographic recovery. No aligned byte
comparison, masks, new placement or gate request. Next isolate which
codegen inputs move the context address calculation before the loop.
