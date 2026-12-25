# RE-010 #3924 scheduled cancellation deque row destruction

Action-dispatch, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 60ec7a248f7f44130c846f712942d8bd621179e3. MIT probe, Rust sysroot
MIT OR Apache-2.0. Static object comparison only.

## Reproduce

Run at repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3 with assertions, pyelftools 0.33 and Capstone 5.0.7.
build.sh uses the orders-drop rlib and ThinLTO options, four codegen
units, checked overflow and the RE-002 allocator prefix. No new dependencies.

~~~bash
set -eo pipefail
q=research/work-items/RE-010-node115-schedule-cancel-source/deque-drop
python3 "$q/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$q/trace.txt" -
sha256sum -c "$q/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

orders-drop measured a 533-byte Additional destructor against two
388-byte targets. context.rs retains extra collection operations and
drop entry points on the same live cancellation_inputs.rs types. This
changes inlining. The resulting Additional drop is 108 bytes and still
differs in extent. Its PLT32 relocation at +34 now identifies a separate
VecDeque::drop symbol in both builds. No aligned outer comparison.

The two target FDEs at ELF VAs 0x242dfc0 and 0x242e150 call the same
destination at +93. trace.txt verifies both rel32 encodings and retains
the full callee [0x24fc7a0,0x24fc8ed), its FDE bounds, bytes, disassembly,
object hashes and all three GOTPCREL records. Length zero skips both
loops. The two spans step by 224 bytes. A tag of 2 at row +8 shifts
the fields by eight. The inner releases scale counts by 8 and 32,
skipping zero and also the absent sentinel for the latter. This agrees
with the owned-payload model. The outer backing allocation is separate.

## Implementation and comparison

One complete callee, 321/333 raw bytes equal and 333/333 after placement.
No masks. For offsets 118, 295 and 327 use slot 0x64df4a0 minus four
minus the ELF VA of the field. The slot has a RELATIVE relocation to
0x635de30. Binding sdallocx to that slot is conditional. The replay
rejects a bit change at every byte and each adjacent-slot substitution.
It compares emitted function sections with relocations across fresh builds.

## Results and limitations

Controller candidate for dependency review only, rust-alloc specialization
at 0x24fc7a0. Deduplicate against existing windows before registration.
No first-party byte credit or gate requested. The exact original generic
types, allocator internals, exception tables, outer bodies and integrated
link remain open. Next compare the tree-side helper reached at 0x242e069
and 0x242e0a6 with the same live payload layout.
