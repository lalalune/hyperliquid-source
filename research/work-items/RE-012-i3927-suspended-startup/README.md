# RE-012 #3927 | Cancellation during startup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Node runtime and gossip. Base 994bdb0da5ba1db2a783d3ffa649b1f56fbd349b.
Offline comparison of compiler objects with complete target FDEs. No node,
visor or harness execution. No gate change.

## What the second pair shares

The [earlier decode](../RE-012-i3927-cancellation-pairs/README.md) found
two 1,042-byte cleanups with 26 differing destinations. One [Rust future](suspended.rs)
reproduces the complete cancellation path at both addresses. The build
uses the [P04 capture](../RE-002-node115-rust-core-p04-drops/harness/src/bin/cons.rs)
for the unpolled state. The suspended state keeps the same five large
and channel drops, an Arc and two trees. Their addresses in the future
differ from the offsets in the initial capture.

| Target interval, end exclusive | Raw object bytes equal | Fixed bytes equal | Placed bytes equal |
| --- | ---: | ---: | ---: |
| 0x2aa1170..0x2aa1582 | 897 | 878/878 | 1,042/1,042 |
| 0x2c8d400..0x2c8d812 | 902 | 878/878 | 1,042/1,042 |

The [compiler record](compiler.json) contains the unplaced bytes and
relocations. Each placement uses all 41 four-byte operands, with no
changes outside them. The [verifier](verify.py) selects the destinations
by symbol and copy, applies S + A - P, checks each GOT slot through its
RELATIVE target, then compares the whole [result](placed.bin) with the
node. The two halves are in table order. The prior independent decode
supplies a second check on every field and on the eight incoming edges.
The CIE, CFA instructions, personality, range, LSDA and type references
also match for both copies and each checked helper.

## Dispatch and ownership

A byte at +0xab4 selects the exit. Zero tail-jumps to the original
capture cleanup at 0x2a97d80 or 0x2c86020. Three releases the nested
future at +0x7c8, then the outbound capture at +0x650 and saved owners
down to +0x370. Other values reach the epilogue at +0x20e. The stores
at +0xab5 through +0xac4 clear sixteen bytes in the suspended path.
An unwind through an earlier owner can still drop the two handles at
+0x5e0 and the two sets at +0x4e8 through out-of-line helpers.

| Same build | First path | Second path | Bytes per body |
| --- | --- | --- | ---: |
| State | 0x2a97d80 | 0x2c86020 | 693 |
| Both | 0x2ab5540 | 0x2c9aa20 | 103 |
| View and ViewG | 0x2abc340 | 0x2ca02f0 | 168 |
| B20 tree cleanup | 0x246e3a0 | 0x246e3a0 | 139 |

The seven distinct helper addresses already have windows. Both View
types compile to the same placed body on each path. The capture's
constant at 0x457d20 is compared in full. The model also uses the
[connection task](../RE-002-node115-connection-task-glue/README.md)
and [outbound capture](../RE-001-node115-out-capture-local/README.md)
as call boundaries. Their storage, other opaque owner types and the
upstream Arc payloads are stand-ins. The call bindings do not establish
their bodies, the poll implementation, or the original type names.

The [records](records.json) list the caller starts and relative offsets.
Each path has two calls from a startup poll (0x2af0660 or 0x2cbbbe0),
one call from its [outer cleanup](../RE-012-node115-node-runtime-p01-probes/)
at 0x2ac67f0 or 0x2ca8ff0, and a tail jump from a 33-byte wrapper.
Attribution follows the two counted startup callers and the original
capture. Both polls include consensus locations too. These results
cover cancellation and leave both poll bodies unmatched.

## Controls and reproduction

Keeping a u64 across the await in place of a u32 leaves the 41 fields
and length intact. It shifts the nested address by eight bytes and the
tag and flag offsets by four. The [control](shift.json) differs at
29 fixed positions on each path. The tests also exchange the capture
destinations, redirect a GOT slot, corrupt the LSDA and change every
operand addend in turn.

Run from the repository root with rustc 1.95.0, Python 3.14 and the
repository unwind reader. The [build](build.sh) appends the new model
to the P04 source before main and adds two payloads to its upstream
crate. It uses 16 codegen units for the probe and emits objects only.
The [offline log](offline.log) reports both placements and controls.

```sh
p=research/work-items/RE-012-i3927-suspended-startup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild | diff -u "$p/offline.log" -
python3 -B tools/run_tests.py --only test_node_runtime_suspended_startup_115.py
```
