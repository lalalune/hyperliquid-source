# RE-010 #3924 scheduled tree successor and release call attribution

Action-dispatch, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b9ec48a6ee2eac02565e486f91200977a0485641. MIT research with Rust
MIT OR Apache-2.0 sysroot. Static comparison only.

## Reproduce

From repository root with Python 3.12.3 assertions enabled, pyelftools
0.33, Capstone 5.0.7 and rustc 1.95.0 (59807616e). Use the sibling
deque-drop checked-overflow four-unit ThinLTO builds of live
src/action-dispatch/src/accounts/cancellation_inputs.rs and probe.

~~~bash
set -eo pipefail
d=research/work-items/RE-010-node115-schedule-cancel-source/tree-successor
q=$d/../deque-drop
python3 "$d/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$d/trace.txt" -
sha256sum -c "$d/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

tree-navigation checked destinations by occurrence across the 938-byte
ELF FDE [0x244b6e0,0x244ba8a). This replay follows both successors of
each conditional from exhaustion 0x244b8c4, internal descent 0x244b73f
and bad tag 0x244ba7b to the leaf step, common store or UD2. The
tree-first-item and tree-terminal checks run again on the same inputs.
trace.txt gives raw object, placed object and target followed by paired
instructions in traversal order. Object coordinates use the target base.

The inferred parent at +0 and u16 edge at +2472 are captured before
release through RBX. Old height selects 2480 or 2576. After increment,
edge >= parent count (+2474) continues upward. Otherwise the selected
parent supplies the output item. For positive height the first child
load uses parent + 2488 + 8*edge, then +2480 follows left edges for
the remaining levels. Both remainder and eight-load loops reach the
common store with next leaf index zero. Null parent frees the current
node then uses the 600:48 location. Bad tag uses 198:39 directly.

## Implementation and comparison

The ascent loop loads RBX at object +451 and target +496. Its relocation
field maps +454 to +499. Terminal final release maps +856 to +298.
Pairing by occurrence swaps these while preserving slot 0x64df4a0.
The trace checks all eight field destinations including the two
locations and failure slot 0x64df830. Symbol names remain conditional
on tree-navigation bindings and the SysV callee-save contract.

69 paired instructions span 315 object and 309 target bytes. Counting
only equal whole instructions gives 226 raw bytes, 258 after function
placement and 265 after placing each PC32/GOTPCREL field at its paired
instruction using S-4-P. No masks. Five branch encodings and two NOPs
still differ. The graph checks destinations and permits padding at
three specified pairs. Last-byte bit flips rejected for all 66 non-NOP
instructions on each side. Both builds agree. Seven focused tests
passed. Initial make verify passed and baseline catalogue-check
reported stale research/catalogue/components.json.

## Results and limitations

Whole-function placement stays 155/938. No registry or gate request.
Excludes allocator and panic internals, unwind and ELF identity.
Next compare the remaining terminal positive-height descent, including
the different register allocation and multiple-of-eight branch.
