# RE-006 #3915 TWAP start with local Rust call boundaries

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 7707ed292c12bd84b7907e31c41ccffeb6c544ae.
Can the compiler reproduce the complete extents and outgoing call sites?

## Reproduce from root

```bash
set -eo pipefail
d=research/work-items/RE-006-node115-twap-advance-source/start-local
bash "$d/run.sh" work/i3915/replay | tee work/i3915-tests.log
for f in {wide,narrow}.{log,json,hex}; do diff -u "$d/$f" "work/i3915/replay/$f"; done
```

## Evidence

Change types: non-ui
Test results: make doctor and make verify catalogue-check passed on base.
Standalone rustc 1.95.0 -O, two identical objects per variant. Three tests
per layout including capacity zero and one, frozen rows and 2097152
calendar comparisons. Fifteen single-bit corruptions rejected per caller.
Runtime logs: tests.log, narrow.log and wide.log (offline only, test
timing varies). Logs include tool versions, FDE and call checks, original
start-body replay and new objdump. No target execution or linking.

Proof of change: ../start-body produced 667 bytes vs 661 for both callers.
Private non-inlined Rust forwarding functions give six local PLT32 edges
instead of GOTPCREL calls. The started enum, payload and order layouts
and key field ordering reproduce all target stores outside the event
payload in sequence. The tag and size are observed, the other variant
is a size witness only. Packing at eight permits natural field alignment
while changing Rust field sorting. These are compiler-specific models.

For ELF VAs [0x5a10870,0x5a10b05) and [0x5a10b10,0x5a10da5)
both compiled extents now equal 661. Both have 564 raw equal positions,
339 contiguous from entry. Each of ten call sites agrees in offset,
encoding and role. JSON lists displacement offsets and expected target
VAs (slots for indirect calls). Excluding only the 40 relocation bytes
leaves 64 unequal bytes within [0x157,0x1a0). The separate store check
traces all 48 initialized bytes there to equal input offsets or constants
assuming disjoint stack and request. No byte patching. Growth, memcpy,
panic and unwind are external dependencies. Local forwarding bodies
stand in for unresolved helper semantics and have no placement claim.

First-party same-size candidates in JSON and compiler-only hex at offset
zero. Neither raw nor relocation-only equality. No gate or registry edit.
Next resolve the detail input and output at 0x5182b60 and 0x5182640.
