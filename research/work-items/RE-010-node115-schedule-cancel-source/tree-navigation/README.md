# RE-010 #3924 scheduled market tree navigation

Action-dispatch, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e640d27065b6e198c0e5ab925b3a8ab660f7132f. MIT probe, Rust sysroot
MIT OR Apache-2.0. Static offline analysis.

## Reproduce

Repository root, Python 3.12.3 with assertions, pyelftools 0.33, Capstone
5.0.7, rustc 1.95.0 (59807616e). Use the sibling deque-drop build unchanged
with checked overflow, ThinLTO and four codegen units. No captured execution.

~~~bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source/tree-navigation
q=$p/../deque-drop
python3 "$p/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$p/trace.txt" -
sha256sum -c "$p/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

Previously the deque branch was compared. Here the same live
src/action-dispatch/src/accounts/cancellation_inputs.rs probe's Additional
drop relocation +26 leads to BTreeMap drop. Its +102 and +151 PLT32
fields identify one dying_next symbol. In #115 both 388-byte cleanup
FDEs inline the tree loop. ELF VAs 0x242e069, 0x242e0a6, 0x242e1f9 and
0x242e236 call the same 938-byte FDE at 0x244b6e0. Inlining is inferred.
trace.txt retains the sibling baseline, both full navigation disassemblies,
input and output bytes, bindings and mismatch offsets.

## Implementation and comparison

The two builds agree. Apply signed S - 4 - P to PC32 and use the slot
as S for GOTPCREL. No masking. All eight RIP-relative destinations agree
in sequence. Allocator fields +394,+454,+856,+904 correspond by occurrence
to +229,+298,+499,+904. Both sides reference slot 0x64df4a0 four times.
The final two unwrap calls use 0x64df830. Slot names are conditional on
these bindings. RELATIVE addends are 0x635de30 and 0x1680c10 respectively.

The two PC32 references select 0x642fba8 and 0x642fc20. Both 24-byte
records agree before relocation including navigate.rs positions 600:48
and 198:39. Source absolute pointer relocations and target RELATIVE
addends resolve to the same 95 bytes at target 0x43a956. Source trailing
NUL excluded by length. Swapping locations, changing each record/path
byte separately and changing all eight displacements separately failed
the corresponding checks.

## Results and limitations

139/938 raw and 155/938 placed bytes agree, including a 55-byte placed
suffix. Full identity fails. Matching operand sequence does not prove
equal CFGs, register call provenance or allocator internals. Preserve
foundation node115-w20-sysroot-mono-244b6e0 as separate evidence. No
new registration or gate. Seven locked tests passed. make doctor,
make verify and make catalogue-check passed during baseline checks
(the checkout advanced from 860380e9a3 during verify, with unchanged
component and packet family). Next isolate the tree drop loop in the
outer pair and compare payload destruction across the different layouts.
