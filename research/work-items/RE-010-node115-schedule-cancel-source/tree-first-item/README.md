# RE-010 #3924 scheduled cancellation first item and leaf continuation

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b1be079abe4f924b0745884f46de4638192cd7da. MIT probe and Rust
MIT OR Apache-2.0 sysroot. Static analysis only.

## Reproduce

Repository root, Python 3.12.3 with assertions, pyelftools 0.33, Capstone
5.0.7, rustc 1.95.0 (59807616e). Sibling deque-drop/build.sh compiles
live src/action-dispatch/src/accounts/cancellation_inputs.rs plus probe
with checked overflow and four-unit ThinLTO.

~~~bash
set -eo pipefail
d=research/work-items/RE-010-node115-schedule-cancel-source/tree-first-item
q=$d/../deque-drop
python3 "$d/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$d/trace.txt" -
sha256sum -c "$d/MANIFEST.sha256"
cargo test --locked --offline --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

tree-cursor and tree-release-guards left the item pointer and index
handoff assumed. Replay rechecks tree-navigation's four caller edges
from the two 388-byte drops to ELF FDE [0x244b6e0,0x244ba8a), object
identity across builds, and raw target. trace.txt contains both bodies
and checked instructions with the object based at the same VA.

Positive length decrements before checking the low tag dword. For tag
one and zero node the inputs at cursor +16/+24 are root and height.
At 0x244b81b height zero skips descent. Otherwise follow the first
child (+2480) height modulo eight times then in groups of eight.
The multiple-of-eight branch at 0x244b9d7 initializes the full count.
At 0x244b89e both cursor words are cleared together after storing tag
one and the leaf. Object +0xcf reloads those zeros while the target
zeroes registers and duplicates the unsigned comparison.

## Implementation and comparison

For disjoint cursor, output and valid tree storage, a started leaf
instead supplies height zero and current index. Index below the u16
count at node +2474 selects the item. The stores at 0x244b981 emit
[node,0,index] and retain [node,0,index+1] at cursor +8. Thus caller
RSP+8 and +24 carry the selected node and pre-increment index for
the 216-byte payload stride. Increment cannot wrap under this bound.

Seven selected instruction spans match 213/213 raw bytes without masks
or relocations. Last seven rows before the total are symbol offset,
target VA, decimal length and bytes. Extending the second span through
JE fails (7475 versus 7472). Both destinations were checked separately.
All 82 object and 86 target instruction mutations (last byte XOR one)
failed the path checks. Seven focused Rust tests passed. Baseline
catalogue-check failed on stale research/catalogue/components.json.

## Results and limitations

No registry or gate request. Whole-function placement remains 155/938.
No claim for allocator internals, unwind, invalid states or ELF identity.
Next verify exhaustion, parent selection and right-child descent.
