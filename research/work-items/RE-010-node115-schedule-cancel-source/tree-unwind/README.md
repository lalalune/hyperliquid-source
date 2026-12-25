# RE-010 #3924 scheduled cancellation tree exception metadata

Action-dispatch, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8cc81718ad55dcc4c174d871de51fcc4891d3d66. Independent MIT analysis
of src/action-dispatch/src/accounts/cancellation_inputs.rs with Rust
sysroot MIT OR Apache-2.0. Static ELF inspection only.

## Reproduce

Repository root, Python 3.12.3 with assertions, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0 (59807616e). The sibling deque-drop
build uses four codegen units, checked overflow and ThinLTO.

~~~bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source/tree-unwind
q=$p/../deque-drop
python3 "$p/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$p/trace.txt" -
sha256sum -c "$p/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

Prior tree-navigation compares code and references. Replay requires its
entire trace including the four callers of ELF VA [0x244b6e0,0x244ba8a).
Here the two builds agree on the object FDE and language-specific data
area (LSDA). Section PC32 relocations identify both from the same FDE.
The target .eh_frame at VA and file offset 0xca6ed8 plus 0x4669b4
uses zPLR, signed PC-relative four-byte offsets to code and LSDA
0x21b944. trace.txt retains the frames, call-site table and selected
instructions. Object code is displayed at target base before relocations.

## Implementation and comparison

All 20 LSDA bytes agree raw. Only [908,921) has a landing pad. This
covers the first inferred unwrap failure call at +915. Action zero
selects cleanup at +936, the UD2 after the second failure call.
There is no table edge to the second call itself. Its own range has
no landing pad. No inference of actual runtime trap or panic behavior.

Raw FDE agreement 67/80. Differences include the CIE delta, code and
LSDA fields and two bytes of DW_CFA_advance_loc2. The instruction
stream after the augmentation agrees at 57/59 bytes. From PC +11
advance 861 bytes in the object or 694 in the target to just after
ADD RSP,8. Both epilogues restore the same six registers then return.
Recomputing only that advance for the target epilogue gives 59/59.
No masks. All 160 LSDA and 472 placed frame instruction single-bit
changes break equality.

## Results and limitations

Seven focused tests passed. Whole-function placement remains 155/938.
No personality binding, global link, execution, registration or gate
claim. Next check whether caller cleanup covers either tree call.
