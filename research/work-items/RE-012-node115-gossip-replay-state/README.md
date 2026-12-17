# RE-012 | Post-apply execution updates and the shared relay schedule

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local files
hashed in [validation.txt](validation.txt). This covers peer_sync.rs,
peer_sync/execution.rs, tests/nv_execution.rs and its publisher tests in
node-runtime plus the proposer integration in hl-node/tests/gossip_execution.rs.

The [post-block study](../RE-017-abci-result-digest-115/README.md)
established the two watermark stores. The [cursor study](../RE-017-abci-tree-cursor-115/README.md)
established the tree walks. The [initial history study](../RE-008-node115-execution-history-producer/README.md)
covered a different state layout at 0x2af6580. Here we follow the
non-validator setup, connect the active message fields to the
[execution poll](../RE-012-node115-gossip-nv-execution/README.md) and
test which side effects survive a closed receiver. The
[location](../RE-001-node115-loc-call-4dff601/README.md) at 0x649cd28
identifies execution_state.rs line 153.

## Initial ownership and round bounds

At 0x2cc1890, 0x2cee660 constructs a queue with 32 slots of 176 bytes in
its first segment. It writes the same queue and meter pointers at result
+0/+8 and +0x28/+0x30. The first pair becomes the sender at stack +0x690
then +0x16b0 then +0x3e0. The second goes to stack +0x1620. At 0x2cc2812
the caller passes that receiver in RCX to slot 0x64e74d8, the NV launcher
0x5a81ed0. The launch itself is separate evidence in the execution poll study.

The initial 144-byte state at stack +0x730 is the result of 0x2cbfd10.
0x2cc23c9 calls 0x595c600 on it. This helper iterates the +0x28
history (32-byte ring rows) and then +0 (64-byte ring rows). Each has a
tree alternative. It returns the largest unsigned live key in RAX and
RDX respectively, zero for an empty collection. The stores at 0x2cc2474
and 0x2cc247c put the values at +0x2d0 and +0x2d8 relative to stack
+0x140. 0x2cc24aa sets byte +0x260 to 1. Rust accepts a prepared
NvExecution, using its live stake ring or tree and the logical jailed tree.

The initial rank list comes from a descriptor at +0x38e0 and interval
at +0x38f8. Slot i uses bytes 69..73 inclusive in an 80-byte record.
The constructor gives the shared object two strong references. 0x2cc24a2
stores one pointer at +0x2c8. 0x2cc288b and 0x2cc2980 transfer the same
pointer to +0x3b0 in the returned structure. This identity matters because
the latter passes through a separate connection constructor.

| Selected copy or call | Sender's schedule pointer | Relay's schedule pointer |
| --- | --- | --- |
| 0x2cc2879, 0x2cc293a, 0x2cc2980 | result +0x2c8 | result +0x3b0 |
| 0x2cbc517, 0x2cbc559, 0x2cb7771 | parent stack +0x9f8 | parent stack +0xae0 |
| 0x2cb779e, 0x2cb786d, 0x2cb77d6 | +0x1e98 then +0x31f8 | R15 |
| 0x2cb7c65, 0x2ad5182, 0x2cb7d67, 0x2cb7e16 | +0xc98 | +0xd0 then +0xdb8 |
| [Parent copies](../RE-017-entry-checkpoint-115/projection.json) at 0x2cb7e84 through 0x2cb8083 | parent +0x700 | parent +0x820 |
| 0x2cb97db, 0x2cb9874 | callback +0x568 | callback +0x688 |

This is a conditional static join on the non-pending return with ordinary
copies, stable pointers and no intervening conflicting stores. The
descriptor callback 0x2a92960 reaches 0x5a6e1e0 via 0x64e71d0. The worker
uses callback +0x678 as the relay's argument and +0x2a0 as the execution
publisher. Their respective +0x10 and +0x2c8 loads recover these pointers.

## Publication order in 0x4dfe6d0

After the application call at 0x5a6ea10 the label at 0x93b130 reads
`run_node_send_execution_state`. The call at 0x5a6ead6 uses node.rs
425:14. On the direct profiling path 0x4f1ec10 dispatches to 0x4fc5d70,
which calls 0x4dfe6d0 on the saved subobject and owner-body +0xb00.

1. With byte +0x260 equal to 1, read the expanded state's +0x1a48
   and +0x1940 histories in reverse logical order. A key at or below
   the corresponding saved cutoff ends that scan. The first vector
   includes empty jailed sets. The second tests **after** the cutoff
   and skips a zero word at ring row +0x30 or tree value +0x28.
   A skipped row can be offered later if still above the cutoff.
2. The 176-byte message carries the two vectors at +0 and +0x18 and the
   state's +0x30 word at +0x90. There is no monotonic execution test at
   this send site. The consumer takes the maximum. At 0x4dff366..0x4dff47b
   advance each cutoff to the largest included round, leaving it alone
   for an empty vector. An empty pair of vectors still leads to a send.
3. At +0x4450 a minimum-i64 tag selects an empty list. Otherwise copy
   the five-byte slots, preserving holes and duplicates. The interval is
   always read from +0x4468. 0x5ab1c00 makes a new 48-byte owner, and the
   0x4f22400 direct path reaches 0x4fbc668 to replace the pointer under the
   cell lock. The [relay](../RE-012-node115-gossip-connection-updates/README.md)
   reads it via 0x4f24140 and 0x4fbc8f0. Rust updates these two fields
   under exclusive access, preserving local membership and override inputs.
4. Increment the pending count. The open path reserves two permit units,
   calls 0x581aeb0 and marks the slot ready. The closed path calls
   0x5a52040 and decrements pending. Neither rewinds either cutoff or
   the schedule. Rust accepts a consuming send callback with a boolean
   result. The callback owns queue accounting. A failure does not trigger
   a retry. The fast worker's application remains an external provider.

## Evidence and limits

From the root run

```sh
python3 -B research/work-items/RE-012-node115-gossip-replay-state/verify.py
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml --test nv_execution
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test gossip_execution
(cd research/work-items/RE-012-node115-gossip-replay-state && sha256sum -c MANIFEST.sha256)
```

[records.json](records.json) retains FDE hashes, virtual addresses, bytes,
disassembly and per-instruction visit flags. Capstone checks boundaries.
[Startup inputs](startup.jsonl) include 80 initializations. The
[publication cases](cases.jsonl) record 102 sequences with 305 sends,
227 read through 0x5818c00 and 78 observed at drop. They include 1,159
jailed rows, 835 stake rows, 1,925 order slots and 179 messages with
both histories empty. Eleven in-memory mutations change observed values.
The two release builds agree on the Rust object and linked tests. Their
lib.rmeta and enclosing archives differ. There is no byte equivalence claim.

The interpreter uses synthetic memory and allocator, copy, comparison and
clock boundaries. Initial state, timer setup and the cell initializer are
supplied. The launch interval 0x2cc24b2..0x2cc2864 is bypassed in the setup
traversal. Parent handoffs are static context. The update traversal uses
real small jailed set copies. The output of 0x4dff980 is represented by
distinct tokens after checking its argument positions. No stake conversion
is claimed here. Auxiliary state fields are empty. Each publication probes
an empty or closed synthetic queue, preserving publisher cutoffs between
calls. It observes disposal at the drop call and stops at the final timing
block. The receiver's existing tests cover the separate polling side.
The exclusive Rust view omits shared pointer accounting, wakeups, lock
contention, profiling, panic paths and other message fields. Byte +0x260
equal to zero takes additional firewall and map paths. Those paths, full
application and startup wiring and whole-component identity remain open.
No captured artifact was run.
