# RE-011 · #3922 · Cancellation while waiting for a permit or a simulation job

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, bx_f8vypmgd_agent-2, developed on aa8e42d919.
Which inputs survive the first suspension and who owns them at the second?

## Evidence

- Change types: non-ui
- Proof of change: The [Rust model](harness.rs) reproduces two previously absent child future destructors. [Records](records.json) retain FDEs, route and helper edges, raw differences, object relocations and exception tables. The [estimate packet](../RE-011-i3922-estimate-cancellation/README.md) stopped at the call into the first child.
- Test results: Python 3.12, pyelftools 0.33, rustc 1.95.0 on Linux x86-64. Two compilations agreed. Shortening the pending wait by one word retains both lengths but changes instructions at +48. The comparator rejects a short body, an opcode change, a missing relocation and the other method's input and job targets.
- Runtime logs: [Offline comparisons and 95 crate tests](offline.log). Neither the captured node nor the model runs during comparison.

```sh
d=research/work-items/RE-011-i3922-simulation-dispatch
python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Target observations

All addresses are ELF VAs. The registered request polls select handler
tables through the LEAs at 0x2d06804 and 0x2d090a2. Each table pairs an
outer drop with a handler poll. Both call the same child for that method.
The outer drop passes frame +0x1e0. The poll also calls the child on unwind.

| Method | Outer call | Poll calls | Child FDE | Input drop | Job drop |
| --- | --- | --- | --- | --- | --- |
| eth_estimateGas | 0x29eadf9 | 0x2a22d3e, 0x2a232b8 | 0x29effc0..0x29f00e6 | 0x29ebee0 | 0x29f32d0 |
| eth_call | 0x29ea6ac | 0x2a2a9a8, 0x2a2b699 | 0x29f1450..0x29f1576 | 0x29eba30 | 0x29f5440 |

The child reads +0x240. State 0 tail-jumps to input cleanup. State 3
checks +0x442, +0x428 and +0x422. Relative to the suspended frame at
+0x250 these are +0x1f2, +0x1d8 and +0x1d2. The last two select a
release at +0x10 or +0xa0 through 0x29f5390, or at +0x108 through
0x29e4430. The limiter poll's unwind calls at 0x2a045f3 and 0x2a04603
reach 0x29ea4e0 and 0x29ead60. Both match the nested Rust models with
the same two release targets. The nearby resume checks reference
base/src/lu.rs lines 33 and 24. These 68 and 97 byte bodies are
supporting comparisons only.

State 4 calls the job drop on +0x250. Both suspension paths clear
+0x242 and test +0x241 before releasing the saved inputs at +0x450.
The cleanup path repeats the test on unwind. Each job independently
calls its own input drop at +0x5d and +0xcb. That distinguishes the
methods even though the unlinked child instructions are identical.

## Interpretation and limits

The model holds the input across permit acquisition and moves it into
the job. Early exits model conditional ownership. The original predicates,
niche types, payload fields, job execution and child poll remain open.
The opaque helpers keep calls out of line and allow unwinding. Their
implementations earn no credit. The outer eth_call drop remains unmatched.

Edition 2021, -O, overflow checks, one codegen unit, v0 symbols, object
output. No linked operands or byte placement. The two bodies have 524/588
raw equal bytes and 516/516 equal outside 18 four-byte PLT32 or GOTPCREL
fields. A single bidirectional map covers eight symbols across the four
comparisons. No referenced literals, jump tables or relaxations. Each
child's 56 exception bytes agree. Unwind programs, linked layout and the
full denominator remain open. No gate change.
