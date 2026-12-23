# RE-009 #3923 abci history split release destinations

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 7f21f18d2f99514a8d8d5c84635931ecb883bada. Static ELF VAs only.

## Evidence

Change types: non-ui
Proof of change: ../split-graph/graph.json compared four register-call
pairs by encoding alone. For both 0x4de4560 and 0x4de55d0 graphs,
all eight sites now have a single reaching definition on normal paths.
The slot is shared with eight cleanup calls. RE-002-node115-harness-rematch-05
lists two uncertain je_sdallocx references per body. This resolves the
native endpoints and compares the release arguments. Compiler-side
dynamic binding and other differing helper calls remain open.

Runtime logs: results.json contains all eight native FDE bodies, instruction
tails, load bytes, relocation and the 165 allocator bytes. tests.log has
checkout prefix removed. From repository root with Python 3.12.3,
Capstone 5.0.7, GNU readelf 2.42 and rustc 1.95.0 (59807616e)

    p=research/work-items/RE-017-node115-digest-reference-handoff/split-release
    python3 -B "$p/verify.py" | diff -u "$p/results.json" -
    cargo test --locked --offline --manifest-path src/node115-digest-reference-handoff/Cargo.toml --test history --test demotion -- --nocapture

Test results: 32 rejected mutations (load displacement, call register,
cleanup displacement, flags zeroing). Three Rust tests passed including
48,730 flat and 3,933 tree cases. These test timer.rs history semantics
only. No execution of captured programs.

## Implementation and limits

For FDE pairs 5252bc0/52546f0, 51c0b00/51c0e20, 57ddf80/57df480
and 5b4ba30/5b4dcf0 (hex), follow both conditional successors through
loops with a live bit for the slot load. Kill it on writes including
subregisters. Assume returning calls preserve rbp and r12 per SysV.
Only the third pair uses r12. All load 0x64df4a0, R_X86_64_RELATIVE
to 0x635de30. That FDE matches 165/165 registered jemalloc
_rjem_sdallocx bytes without masks. Cleanup is checked locally without
assuming a landing-pad predecessor. At both sites the nonzero path
passes a pointer, 96 times the tested word modulo 2^64, and zero flags.
This supports release of a nested flat allocation within 80-byte
history rows. The multiplier describes the nested element.

The harness comparison uses existing hashed compiler slices from the
two registry shards, no new builds. Literal comparison from test through
register call or cleanup opcode excludes the final cleanup disp32.
No whole caller identity, unwind, allocator internals, live binding,
registration or gate claimed. Next bind the two panic location records
and their triggering branches in the split roots.
