# RE-008 #3926 — How does the in_msg worker close its Task receiver?

Consensus, Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 9e2cb512dd with the [worker drop](../RE-008-i3926-in-msg-drop-5a5ba50).
One new complete FDE [0x5a3b0b0,0x5a3b292). No gate change.

## Observations

The worker table at 0x64b8df8 identifies the 152-byte capture and its
destructor 0x5a5ba50. That destructor calls 0x5a3b0b0 at 0x5a5ba57
on the base of the capture. The constructor 0x5a79040 also calls it
at 0x5a79328 with rsp+0x80, on the allocation failure path for the
separate shared counter. [offline.log](offline.log) traces both paths
back through the constructor to the server.rs 83:40 caller.

The receiver reads a pointer at +0. It checks the byte at +0x1b8,
sets bit zero at +0x1c0, takes the lock at +0x188 and calls through
0x64e01e8. The slow lock branch goes through 0x64e01f8. At +0x110
it atomically sets bit one. For a zero prior value it clears the
optional callback at +0x100, resets +0x110 and uses the table's
+0x18 entry with the data at +0x108 if present.

The two drain loops call 0x5818e00 at 0x5a3b1a9 and 0x5a3b1e9.
For tags through 0x8000000000000003 inclusive, each subtracts two
atomically at +0x1c0, branches to the abort slot on borrow, retests
the tag and calls 0x5a4c620 for a live item. The first loop's unwind
path drains through 0x5a47090 before releasing the shared channel.
The second proceeds to release directly. Both normal and exceptional
last-reference paths use 0x64e6f00, resolving to 0x5a8d900.

## Reconstruction and controls

[Batch 18](../RE-008-node115-consensus-identity-batch-18) left this
receiver bound by role. The MIT [probe](receiver.rs) instantiates a
Tokio 1.53.1 unbounded receiver of the batch 17 Task model. The two
loops agree with explicit and guard drains. The [build](build.sh)
requests inlining for the receiver and optional read drops while
outlining pop and Task destruction. Its ThinLTO settings are experimental.
Ordinary loop rotation yields 528 bytes with four pop edges. Keeping
the internal receiver drop out of line gives 80 bytes and no direct pop
calls. Both controls differ in range, CFA and LSDA.

[bodies.bin](bodies.bin) is the unmodified STT_FUNC. [census.json](census.json)
records 442/482 raw equal and 430/430 equal outside six PLT32 and
seven GOTPCREL fields (width four, addend -4). The verifier checks
symbol reuse, direct linked targets and all target edges. Binding those
fields to the observed destinations predicts the entire FDE. Object
and linked unwind agree including all nine LSDA sites. Short and long
extents and single-bit flips in every byte fail the code or destination
checks.

The same linked pop matches 501/510 raw, 498/498 outside three fields
including one PC32 reference to a panic Location. The paths differ
but both end at list.rs 416:45. The pop already has a vendored window.
The guard measures 112 versus 130 and the payload drop 642 versus 188.
No further credit. Their joint identity, callback implementations,
runtime behavior and whole-ELF placement remain open.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. Run at repository root. Both locked offline builds
exit successfully. Forced imports report unavailable external definitions
including the allocator. The static inspection link permits unresolved
symbols. No capture or probe execution.

```sh
set -eu
p=research/work-items/RE-008-i3926-task-receiver-5a3b0b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/task-receiver-5a3b0b0-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x5a3b0b0 --stop-address=0x5a3b292 artifacts/node/115/hl-node
```
