# RE-010 #3924 scheduled cancellation caller cleanup routing

Action-dispatch, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ba7c199a9e9ed6f7e350fc1a3aa2456e87d234c3. Independent MIT
analysis with Rust sysroot MIT OR Apache-2.0. Static inspection only.

## Reproduce

Repository root, Python 3.12.3 with assertions, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0 (59807616e). Reuse deque-drop's
four-unit ThinLTO build with overflow checks on the live
src/action-dispatch/src/accounts/cancellation_inputs.rs probe.

~~~bash
set -eo pipefail
p=research/work-items/RE-010-node115-schedule-cancel-source/caller-unwind
q=$p/../deque-drop
python3 "$p/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$p/trace.txt" -
sha256sum -c "$p/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

tree-unwind checked the callee. This binds both caller FDEs via their
signed PC-relative LSDA pointers. trace.txt retains frames, tables
(without alignment padding), protect ranges and disassembly in ELF VAs
or object offsets. Both builds agree. Object Additional protects
[30,38) with pad 73. Both 388-byte functions at 0x242dfc0 and
0x242e150 protect [90,98) with pad 353. Each interval contains
a register move and a call. The latter targets 0x24fc7a0, matched
to VecDeque drop by the required tree-navigation replay. Action zero
denotes cleanup. Target tables begin at 0x21a584 and 0x21a594.
No entry covers the preceding 90 bytes. Neither tree call (+169,
+230) has a local landing pad in the remaining [98,388) interval.

## Implementation and comparison

On pad entry the exception in RAX survives in RBX (object) or R14
(target). Inferred capacity at owner +0 survives the deque call in
R14 or R15 respectively. Zero skips release. Otherwise pass the pointer
from owner +8, low 64 bits of capacity times 224 and zero flags to
the inferred sdallocx slot 0x64df4a0. Both paths restore the exception
to RDI and call 0x63f0a50. The PLT jump resolves through JUMP_SLOT
0x64ee178 for _Unwind_Resume. No runtime binding claim.

Each target pad matches 19/35 raw bytes against Rust. The checks
compare all nine instructions with register roles and call destinations
resolved separately. No masks. All 105 low-bit byte mutations failed.
The two target pads are separate compiled occurrences.

## Results and limitations

tree-cursor established a second endpoint at cursor +32. Across
[0x244b6e0,0x244ba8a) and its object counterpart all 19 direct RSI
memory operands per body avoid [32,64). This includes LEA. The caller
tables give no tree cleanup route to consume the second endpoint.
Aliases and implicit accesses remain open. Seven focused tests passed.
Baseline make verify passed and catalogue-check flagged stale
research/catalogue/byte-coverage.json. No production edits, registry
or gate request. Next trace cursor aliases through saved registers
and the stack spill on the ascent back edge.
