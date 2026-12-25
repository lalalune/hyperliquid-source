# RE-010 #3924 scheduled cancellation tree release guards

Action-dispatch, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2609fc09d825368b2012e84705c5692f27cfec63. MIT probe, Rust sysroot
MIT OR Apache-2.0. Only independent Rust is executed.

## Reproduce

Repository root, rustc 1.95.0 (59807616e), Capstone 5.0.7, Python
3.12.3 with assertions and pyelftools 0.33. Reuse the two deque-drop
ThinLTO builds and tree-navigation symbol and target checks. The
independent System recorder runs single-threaded without Cargo.

~~~bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source/tree-release-guards
q=$p/../deque-drop
mkdir -p work
for x in a b; do
    rustc --edition=2024 -O -A dead_code "$p/observe.rs" -o work/md-obs-$x
    work/md-obs-$x | diff -u "$p/observed.txt" -
done
python3 "$p/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$p/trace.txt" -
sha256sum -c "$p/MANIFEST.sha256"
~~~

## Evidence

Earlier owned-payload checked individual offsets and aggregate sizes.
This compares every instruction on the item path through the backedge
and distinguishes allocations even when sizes coincide. trace.txt keeps
raw bodies and focused disassembly. Relative offsets are decimal.
Both 388-byte ELF FDEs 0x242dfc0 and 0x242e150 use [245,338).
The live cancellation_inputs.rs probe's 268-byte BTreeMap drop uses
[164,254). The incoming node in RAX and corresponding item index
at stack +24 versus +16 are assumed equal. Each payload begins at
node + 96 + index * 216. A leading dword of 2 shifts fields eight
bytes. The first capacity at +48 gates a release from +56 with scale
8. The next capacity at +88 gates +96 with scale 32. Both clear EDX.
The slot binding is conditional as in tree-navigation.

## Implementation and comparison

Target branches at +315 and +320 skip the second buffer for the high
bit alone or zero. Object +236 skips signed nonpositive values. For
a present Vec of 32-byte elements, capacity is bounded by
(2^63 - 1) / 32. Thus the guards agree throughout the valid domain
including the absent sentinel. The synthetic integer 2^63 + 1 passes
only the target guard. No invalid allocation is built.

Each copy passes 60 projected cases including maximum capacities.
Last-byte changes to 24 source and 27 instructions in each target
were rejected. Two recorder builds give identical observations for 75
single-row trees. Both target projections agree on buffer identity,
order and size for all rows. Each run also checks the final 2480-byte
leaf release. Empty vectors with reserved capacity isolate the capacity
test. The recorder maps pointers to field names before printing.

## Results and limitations

No aligned byte comparison across the unequal outer extents, no masks,
registration or gate. No claim for unwind paths, allocator internals,
the complete navigation CFG or original type names. Next compare the
initial tree cursor construction and the non-null handoff to this loop.
