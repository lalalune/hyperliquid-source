# RE-010 #3924 scheduled cancellation cursor and output aliases

Action-dispatch, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7437a9d5b561b0bd822e3c3a51639c38c1de95c4. Independent MIT static
analysis of src/action-dispatch/src/accounts/cancellation_inputs.rs
with Rust sysroot MIT OR Apache-2.0. No captured execution.

## Reproduce

From root with Python 3.12.3 assertions, Capstone 5.0.7, pyelftools
0.33, rustc 1.95.0 (59807616e), four units, ThinLTO, overflow checks.

~~~bash
set -eo pipefail
d=research/work-items/RE-010-node115-schedule-cancel-source/tree-aliases
q=$d/../deque-drop
python3 "$d/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$d/trace.txt" -
sha256sum -c "$d/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

caller-unwind counted direct RSI operands only. Here tree-navigation
first rechecks the complete bytes, relocations, two builds, four call
sites and FDE [0x244b6e0,0x244ba8a). Offsets in trace.txt are decimal
from that ELF VA or the corresponding object symbol. Entry RSI is
cursor C and RDI is output O per tree-cursor. Valid tree allocations,
caller frame and helper stack are assumed disjoint. Loaded tree pointers
are independent of C and O. No claim for malformed overlapping storage.

## Implementation and comparison

Enumerate distinct instruction and pointer-map pairs to a fixed point,
following both conditional edges. Track register copies, LEA offsets,
full overwrites, the single stack slot and SysV volatile kills. Reject
unhandled alias reads. Capstone reports a read for 0f1100. Decode this
MOVUPS store explicitly. At +460 target and +204 object RAX addresses
C+16 and writes through C+31 inclusive. At target +484 the spill holds
O. R13 holds C across the release at +550 and restores RSI at +568.
The next instruction restores O. Both builds have the same multiset
of 23 access sites including four output writes. No C-derived access
intersects [32,64). This is local to dying_next, assuming three release
arguments and one location argument for unwrap_failed. RSI still carries
C at the +930 failure call. Callee internals excluded.

## Results and limitations

225/225 target and 224/224 object instructions visited in 306 and 318
states. Changing length displacement to 32, shifting the vector store
across the endpoint and adding an index to the spill reload all fail
on both sides. Seven tests and both unwind replays passed. No masks,
production changes, registry or gate request. Placed identity remains
155/938. Next verify the residual RSI value is killed in the linked
failure callee and compare that entire function to the Rust dependency.
