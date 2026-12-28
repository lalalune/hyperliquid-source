# RE-012 #3927 · Blocking receive in the slow ABCI driver

Does the boxed thread at `0x5a34440` wake once per second to poll the block
queue? **No. The wait has no deadline.** This also holds for the contended
mutex path. A pending notification can bypass the wait completely.

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `2c8b830a38326a5041ee81a401121a0a9045efdf`. Addresses
are ELF virtual addresses before load bias. Instruction offsets in the
path tables below are relative to the respective function starts.

## Observations

The [constructor](../RE-012-node115-slow-abci-driver-start/) installs the
184-byte capture in a box. Table `0x64b8a00` has alignment 8, drop
`0x5a579d0` and call slot `+24` targeting the 3,935-byte FDE ending at
`0x5a3539f`. This is a B lead in the node-runtime inventory.

The [earlier receiver check](../RE-008-slow-abci-driver-recv-115/) ended
at the slot and described the immediate `0x3b9aca00` as a one-second
timeout. That left the choice between a timed and untimed implementation
unresolved. The corrected check includes the comparison and syscall setup.
[records.json](records.json) records the instruction bytes, branches, slot
destinations and SHA-256 of all three FDEs used to follow the argument.

| Driver offset | Helper | Saved argument | Equality path | Alternative |
| --- | --- | --- | --- | --- |
| +0x71b | 0x5bb4670 via 0x64e73b8 | ECX to EBX to stack +0x14 to EBP | +0x1fa falls through, +0x232 clears R8D | +0x246, +0x28e points R8 at stack +0x30 |
| +0x7e0 | 0x5bb59d0 via 0x64e01f8 | EDX to EBP to stack +4 | +0x280 and +0x384 reach +0x290, +0x2a6 clears R8D | +0x3da, +0x3ce points R8 at stack +0x30 |

Both equality paths skip the syscall if the observed word is zero. Otherwise
they pass `(202, &word, 128, 1, NULL)` to the imported `syscall` at
`0x64e06b8` and recheck the word. The unequal branches consult a clock and
can supply a timespec. The Linux interpretation is a private futex wait,
consistent with the vendored [parker](../../../src/net-utils/vendor/parking_lot_core-0.9.12/src/thread_parker/linux.rs)
and [Tokio state transitions](../../../src/net-utils/vendor/tokio-1.53.1/src/runtime/park.rs).
The Rust names and optional deadline type are inferences.

## Independent comparison

[driver.rs](driver.rs) uses Tokio 1.53.1 unbounded MPSC, blocking receive
and an independent Arc counter. [compiler.py](compiler.py) stages the
existing [vendored build](../RE-012-i3927-node-runtime-dec24-wave15/harness/)
with rustc 1.95.0, release ThinLTO, one local codegen unit and overflow
checks. It builds offline and extracts the relocatable object. The second
build disables loop peeling and controls inlining of the channel and drop
helpers. [compiler.json](compiler.json) retains both bodies, fields, unwind
records and the exact LLVM options. No byte masks or placement changes.

| Body | Bytes | Instructions | Equal bytes at identical raw offsets |
| --- | ---: | ---: | ---: |
| Node | 3,935 | 755 | — |
| Default | 4,666 | 858 | 334 |
| Tuned | 3,996 | 762 | 578 |

Both builds first differ at +0xd. The tuned frame reserves 0xaa8 bytes
versus 0xa98. The 105 tuned relocation fields remain unplaced. The worker
service signatures, opaque state, snapshot and row payloads model layout
only. The probe leaves externals unresolved and must never be run.

[paths.py](paths.py) evaluates decoded instructions on synthetic stack
and heap memory with the repository's integer and vector interpreter.
The source and target use separate offsets and register assignments.
Both are checked against explicit event, argument and memory expectations.

* **176 queue cases.** The first empty pop registers a waker before retry.
  A second empty result checks the closed byte and the count against two.
  An end marker exits directly. A taken block subtracts two from the
  channel word, then decrements the separate backlog once. Tests compare
  all 88 bytes, both low bit values, underflow and the largest word values.
* **30 parking cases.** State 2 is consumed before locking or during the
  arm race. State 0 can become 1 and wait until a notification. Spurious
  returns repeat the wait. A contended guard uses the slow unlock path.
  Invalid states reach the panic prelude.
* **28 cleanup cases.** The two exception tables each have 35 entries.
  Seven call sites are checked with two budget states and two guard values.
  Queue exceptions restore cooperative state. Wait exceptions release
  the mutex before dropping the waker. An exception in that drop skips
  a second drop and goes to sampler cleanup.

The evaluated spans cover 192 instructions (967 bytes) on #115 and 212
(1,056 bytes) in the tuned object. They stop at the recorded branch or
cleanup boundaries. Calls return synthetic results, normal receive uses
an absent cooperative budget and interleavings are injected at specified
boundaries. No scheduling, helper equivalence, complete unwind equality or
full driver match is claimed. No catalogue credit. The next comparison
should isolate the lifetime overlap between the startup read buffer and
the sampler and account for stack placement across the two pop paths.

## Reproduce

From the repository root run the following commands. Omit `--rebuild` for
a replay using the stored Rust records. Use `--write` to refresh the
comparison record after checking the inputs.

```sh
python3 -B research/work-items/RE-012-i3927-slow-driver-receive/verify.py --rebuild
python3 -B tools/slow_abci_driver_recv_115.py --check
python3 -B tools/run_tests.py --only test_node_runtime_slow_driver_receive_115.py test_slow_abci_driver_recv_115.py test_slow_abci_driver_start_115.py test_slow_abci_block_sender_115.py test_node_runtime_vtable_closure_115.py
```

## Evidence

Change types: non-ui

Proof of change: The same #115 image now resolves the previous one-second
claim through both wait selectors to a null timeout. The controls mutate
the selectors, pointers, syscall import, queue, counter, call relocations
and wait exception handler.

Test results: Both Rust builds reproduced, 234 bounded cases agreed on
each side and 40 focused tests passed. Inventory reproduction and catalogue
check passed. The full suite did not start because packet verification
stopped on the existing digest mismatch for `src/evm-rpc/src/handlers.rs`.

Runtime logs: [Redacted offline output and tool versions](offline.log).
Neither the captured node nor the generated probe was executed.
