# RE-001 #11358 · Compare displaced and pending row cleanup across unwind

Foundation / node runtime. Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ee0e0c47cccb5b0e308a917216b92714cda23782. Linked VAs.

## Evidence

Proof of change: Tree intake previously stopped short of owned nested
allocations on equal keys. Compare the old value at rsp+72 starting at
1cdecde with the complete standalone 1c5e2e0 FDE used for pending values.
The previous iterator packet established that wrapper independently.

At 1cded34 for element i of n, r13=i+1-n and rbp=-96-88*i.
On failure the LSDA takes 1cdf604. It restores the lookahead head from
rsp+8 to rsp+264 before testing r13. Negating r13 gives the remaining
count. Subtracting rbp from the base yields the next element plus eight.
The standalone pad 1c5e394 instead decrements the inclusive count and
calls 230e5c0 on the next element base. Its entire 39-byte FDE selects
tree at +8 for H=2^63, nothing for zero, otherwise buffer size tag*32.
Both paths use capacity*88 for the final vector release.

The inline path then sends rsp+240 to 1c58ed0. With synthetic lookahead
71 the replay observes iterator +80 before pending +24 and the original
token at resume. Tree and allocator calls are opaque, as are those last
two wrapper destinations. Action-1 pads checked statically.

## Comparison and limits

968/968 paired normal and 568/568 paired single-failure traces agreed
with independently enumerated events including wrapper differences.
All ternary tag words of lengths 0..4, tight and spare capacity, heads
0, 17, H, H+1. Skipped payloads are synthetic. Eleven mutations rejected
by event assertions or unmapped reads. ABI saves projected out, modeled
only the listed paths, no second failure or valid state claim.
Base make verify passed. Catalogue check reported stale byte-coverage.json.
Annotate node115-btree-row-maps-1cde9f0 and
node115-snapshot-row-drop-1c5e2e0. No new Rust, masks or byte credit.
Next check the complete bulk append object's placed references.

## Reproduce

Change types: non-ui

Test results: From repository root, Linux x86-64 Python 3.12.3
with assertions and Capstone 5.0.7 Intel. Static analysis only.

~~~sh
p=research/work-items/RE-001-node115-snapshot-selection/i11358-referrer-displaced-suffix
python3 "$p/replay.py" | diff -u "$p/trace.txt" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: trace.txt includes raw offline observations and controls.
No node execution, container, whole-ELF or acceptance gate claim.
