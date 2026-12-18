# RE-011 · #3922 · Simulation job cancellation before and after submission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, bx_f8vypmgd_agent-2, developed from 254b4a3188.
The [dispatch drops](../RE-011-i3922-simulation-dispatch/README.md)
pass state 4 to a second future. Which resources does it still own?

## Evidence

- Change types: non-ui
- Proof of change: [Rust reconstruction](harness.rs) and [full comparisons](records.json) of both job destructors, including the route, task table and unwind paths. Only these two FDEs enter the registry.
- Test results: Python 3.12, pyelftools 0.33, rustc 1.95.0. Two builds agree. Changing the desired join state from 0x84 to 0x85 changes exactly byte +0x24 in each function. Removing PhantomPinned yields 293 bytes instead of 271. Both fail, as do an opcode edit, truncation, missing relocation and exchanged input destructors.
- Runtime logs: [Offline verification and 95 crate tests](offline.log). No execution of the model or captured node.

```sh
d=research/work-items/RE-011-i3922-simulation-jobs
python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Target observations

The request tables select the two handler polls. Each poll calls the
corresponding job destructor twice. The other caller is the method's
dispatch destructor, which passes its own +0x250. The job starts at
handler +0x1e0 + 0x250 = +0x430. Its +0x260 coincides with +0x690,
where the handler stores the factory result.

| Method | Dispatch call | Job FDE, end exclusive | Input cleanup | Factory | Task table | Slot +0x20 |
| --- | --- | --- | --- | --- | --- | --- |
| eth_estimateGas | 0x29effe7 | 0x29f32d0..0x29f33df | 0x29ebee0 | 0x2b3a8c0 | 0x644a1e0 | 0x2b1ad20 |
| eth_call | 0x29f1477 | 0x29f5440..0x29f554f | 0x29eba30 | 0x2b3c190 | 0x6449ab0 | 0x2b1a8a0 |

The discriminator at +0x268 selects two paths.

* State 0 decrements the worker Arc at +0x220, then drops the input
  at +0. The descriptor at +0x228 holds an Arc and a count at +0x230.
  If nonzero, the count is passed to 0x5ce5310 after acquisition of
  the byte lock at allocation +0x10. The Arc decrement also occurs
  for a zero count. On unwind, the separate permit destructor at
  0x29f1770 reproduces the release sequence. Its 129 bytes and 32
  exception bytes agree with the model. Shared ownership of that
  helper remains open and it receives no credit.
* State 3 uses the task pointer at +0x260. A locked compare-exchange
  tries to change 0xcc to 0x84. Failure tail-dispatches via task
  +0x10, table +0x20. The verifier follows the two factory LEAs and
  checks the separate worker, reader and join-interest slots in the
  target. Other states return directly.

The [permit lifetime trace](../RE-011-node115-eth-call-permit-lifetime/README.md)
already connects the eth_call allocation to its worker. This comparison
adds the caller's suspended cleanup and the corresponding estimate path.
Dropping join interest does not establish that running work stops.

## Comparison limits

The verifier compiles edition 2021 objects at -O with overflow checks,
one codegen unit, v0 symbols and LLVM inline threshold 500. It compares
the unlinked functions directly. Of 542 bytes, 454 match raw and 454/454
match outside 22 four-byte PLT32 and GOTPCREL fields. Nine symbols map
bijectively across both jobs and the permit witness. All four GOT slots
are resolved. No literal, jump table or relaxation masks apply. Each job's
68 exception bytes agree.

Opaque code keeps helper calls out of line and permits unwinding. The
private field types, pinning and memory order choices are modeling
assumptions. The helper bodies, task scheduling, polling, linked layout,
full unwind programs and component denominator remain open. No gate change.
