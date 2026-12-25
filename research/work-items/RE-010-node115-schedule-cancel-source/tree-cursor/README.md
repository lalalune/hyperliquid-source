# RE-010 #3924 scheduled cancellation tree cursor

Action-dispatch, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 094b568c5bef2108e9023ec4404817bcd19fcde1. Static, independent MIT
probe with MIT OR Apache-2.0 sysroot. No captured execution.

## Reproduce

From repository root, Python 3.12.3 with assertions, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 (59807616e). Sibling deque-drop/build.sh
retains checked overflow, four codegen units and ThinLTO on the live
src/action-dispatch/src/accounts/cancellation_inputs.rs probe.

~~~bash
set -eo pipefail
d=research/work-items/RE-010-node115-schedule-cancel-source/tree-cursor
q=$d/../deque-drop
python3 "$d/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$d/trace.txt" -
sha256sum -c "$d/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

tree-release-guards assumed a node and index on entry. This checks the
producer interface up to the item body and the null exits in both 388-byte
FDEs at ELF VAs 0x242dfc0 and 0x242e150. trace.txt records bytes and
decoded paths. Column one is a decimal byte offset. In the object pair
offsets 108 onward refer to map drop with 108 subtracted, column two
restarts at zero. Unlinked branches print placeholder destinations.
tree-navigation checks all four linked calls to 0x244b6e0 and the two
object PLT32 references. Both builds agree on emitted functions and refs.

## Implementation and comparison

NEG overflows only for the high bit alone. JNO diverts other tags.
The 108-byte Additional object tail jumps with input advanced by 8
to the 268-byte map drop. Linked code instead reads at +8 directly.
For nonzero root both construct two four-word endpoints
[1,0,root,height] followed by length. For null root only both initial
words and length are cleared. No assertion on remaining inactive slots.

Relative to RSP, output starts at 8 linked and 0 in map drop. Cursor
starts 24 bytes later. Both pass these addresses in RDI and RSI, save
them in RBX and R14 for repeat calls and test output word zero. Null
goes to the epilogue. Non-null reaches +245 linked or +164 object with
RAX loaded and the index slot at output +16 untouched by the caller.
These are inferred field meanings. The callee still needs independent
checks for the actual values it writes.

## Results and limitations

59 object instructions and 55 per target checked, all 169 last-byte
bit flips rejected. Seven focused tests passed. Baseline doctor and
verify passed. Baseline catalogue-check failed on stale
research/catalogue/components.json before staging. No generated edits.
No masks or equal-extent claim, no registration or gate. Excludes deque,
unwind and payload bodies. Next check the zero-length cursor against
the helper's node release and terminal return.
