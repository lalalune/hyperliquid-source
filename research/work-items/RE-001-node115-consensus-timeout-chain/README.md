# RE-001 #3929 | Consensus work size and Tokio timeout ownership

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis from fa5eb181d6. Linked VAs, exclusive ends.
[Records](records.json) retain source and target text, masks, slots,
unwind bytes, negative builds, instruction pairs and caller evidence.

## Evidence

The [task comparison](../RE-001-node115-connection-task-drops/) fit three
consensus wrappers with a 0x4d8-byte work substitute. **That size is too
small.** It excluded the live state at +0x4d8 tested in the work drop.
The caller resolves the ambiguity. In poll 0x5a77350, the copy from
+0x48 to +0x538 at 0x5a773d1 and from +0x538 to +0xa20 at 0x5a77475
both use 0x4e0 bytes. The initial copy ends at +0x528. The next ends
at +0xa18, where the caller stores 5.0 as an f64. It also stores 20
at +0x530. This does not by itself establish what 20 measures.

Poll uses length 0x550 twice at 0x5a7769d and 0x5a776af. The second
destination is +0xf20, the argument to 0x5a41a80 on unwind. That
destructor adds 0x70 and calls [0x5a5b3b0,0x5a5b746). Thus the live
work base is +0xf90 and its last word starts at +0x1468. Poll reads
that byte at 0x5a779a8. The eight incoming work edges come from
0x5a5b750, 0x5a44740, 0x5a44a60, 0x5a41a80 and poll. The two scheduler
routes in the task comparison converge on this poll. Its Location
records include node/src/consensus/server.rs 653:26 and 690:18,
net_utils/src/tcp/read.rs 19:110 and write.rs 11:17. The TCP
implementations and Tokio cleanup remain shared.

| Live field | Work offset | Poll offset | Observation |
|---|---|---|---|
| Handle pair | 0xc0 | 0x1050 | calls 0x5a4dd90 twice in poll |
| Work state | 0x140 | 0x10d0 | 0 releases captures, 3 reads, 4 sends |
| Optional rows | 0x170 | 0x1100 | 0x5a55ef0 on unwind, stride 400 in work |
| Header | 0x1c8 | 0x1158 | 0x5a47120 when +0x3c1 and +0x1c0 are 3 |
| Body | 0x200 | 0x1190 | 0x5a462f0 for inner 5, then free and clear +0x1c1 |
| Write | 0x1d8 | 0x1168 | 0x5a59590 when +0x4d8 and +0x4c0 are 3 |

## Implementation and controls

[tasks.rs](tasks.rs) composes two awaits with the locked Tokio 1.53.1
Timeout and two owned semaphore permits. The compiler checks 0x4e0
and 0x550. This replaces the opaque work used in the earlier task
model and tests the [outer enum](../RE-008-node115-consensus-nested-arc-enum-drop-bytes/)
with Tokio Sleep. The reader uses the [gossip model](../RE-001-node115-gossip-work-drop/)
layout. Its payloads, row contents, peer, stream, deadlines and labels
are stand-ins. The peer's final release is an abstract non-unwinding
boundary. The probe does not establish a C ABI.

| Start | Role | Bytes | Raw equal | Fixed equal | Fields |
|---|---|---:|---:|---:|---:|
| 0x5a5b750 | Task | 304 | 258 | 252 | 13 |
| 0x5a44740 | Limit | 97 | 84 | 81 | 4 |
| 0x5a44a60 | Timed operation | 64 | 55 | 52 | 3 |
| 0x5a41a80 | Timeout | 124 | 98 | 88 | 9 |
| 0x5a423a0 | Sleep | 96 | 80 | 72 | 6 |
| 0x5a52490 | Optional timer | 136 | 117 | 112 | 6 |
| 0x5a4f0e0 | Scheduler handle | 43 | 37 | 35 | 2 |
| 0x5a4dd90 | Handle pair | 103 | 88 | 83 | 5 |
| 0x5a51a80 | Permit pair | 260 | 220 | 208 | 13 |
| 0x5a51560 | Single permit | 129 | 111 | 105 | 6 |
| 0x5a8ddb0 | Peer Arc slow release | 57 | 51 | 49 | 2 |
| 0x5a55ef0 | Optional list | 94 | 82 | 78 | 4 |
| 0x5b50990 | List of loaded records | 183 | 156 | 151 | 8 |

Thirteen controls total 1,690 bytes (1,437 raw, 1,366 fixed).
The single-unit and typed peer builds agree on text
and field positions for seven. The typed build changes the symbol hashes
for work and timeout. Replay checks those bindings in that build. Only the one-unit object gives the 136-byte
timer (210 in ThinLTO). Only four-unit ThinLTO gives both permit
bodies (164 and 81 otherwise). No single build matches all thirteen.
Only four-byte zero PLT32 and GOTPCREL fields with addend -4 are
excluded. Ordered destinations, symbols, slots, PLT membership for
resume, LSDA bytes and fixed FDE bytes outside CIE, initial-PC and
LSDA pointers are checked. The semaphore add helper stays external.
Every low-bit byte mutation and either length change fails.
The scheduler handle has 49 fully bound copies, and the single
permit and handle pair four each. The calls from 0x5a52490,
0x5a51a80 and 0x5a5b3b0 select the listed copies.

A separate four-unit build uses the MIT [batch 16 records](../RE-008-node115-consensus-identity-batch-16/source/messages.rs).
Its Option of Vec of Loaded produces identical 915-byte work text.
The work calls the vector destructor at +120 and the option destructor
at +599 (object field offsets). Following the latter’s +20 field reaches
the very same vector symbol. The vector loads the deallocator via
GOTPCREL at +26. The target option at 0x5a55ef0 has a fully bound
twin at 0x57e5130. Work and poll select the former. It remains a
node-runtime control in the frozen roster. This supports a shared
helper interpretation. Concrete element types are still inferred.

### Unequal work extent

The work probe emits **915 bytes against 918**. Its 36 fields and
the node's 35 preclude an aligned comparison. [flow.py](flow.py)
follows both outcomes of every conditional branch and the call-site
landing pads in both LSDAs. The comparison follows internal jumps,
checks external call or jump forms and destinations, and otherwise
requires identical instruction bytes except for the flag address.
The node loads 0x141 or 0x1c1 into r14d and shares a final buffer
free and indexed clear. The probe emits separate calls and immediate
clears. Replay tracks the constant only over an explicit set of
operations and ABI-preserving calls. On a rows exception the landing
pad overwrites r14. All 201 source and 200 target instructions are
visited. This is a bounded flow comparison, with no byte credit.

* Moving the inner payload test to 4 or shrinking the work by eight
  bytes breaks the flow. Shrinking also breaks all three wrappers.
* The typed [peer](named.rs) uses an Arc around a String and two
  words, following the batch 29 allocation model. ThinLTO generates
  a 57-byte slow path with no LSDA at 0x5a8ddb0, the RELATIVE addend
  of 0x64e6f40. Both frees use 0x64df4a0, the second with size 56.
  Its symbol occurs four times in the 980-byte typed work object.
  This build still generates extra exceptional edges. The node has
  no pad on the last peer release. Only the typed build includes
  that independent Arc comparison.
* Changing either clear offset, any of the 35 external destinations
  or one exception successor fails.

## Inventory and replay

Only the work row moves from open to unequal extent in the
[gossip review](../RE-001-node115-gossip-work-drop/). Consensus
keeps 707 of 10,075 disjoint review intervals, 480,136 bytes,
170 raw, 498 relocation-qualified, two unequal extents and 37 open.
Four envelope rows are existing comparisons. The other controls
stay outside this consensus count. No gate, registry or final
denominator change. Full poll, linked data, CIE, real payload types
and helper closure remain open. Next isolate the compiler decision
to share the buffer release.

From repository root on x86-64 Linux with Python 3.12, pyelftools
0.33, Capstone 5.0.7 and Rust 1.95.0, replay the gossip review first.
The compiler saves ThinLTO objects. No captured code or probe is run.

```sh
set -eu
p=research/work-items/RE-001-node115-consensus-timeout-chain
for x in a b; do
    d=work/counter-$x
    bash "$p/build.sh" "$d/chain" "$d/deps"
    python3 -B "$p/compare_chain.py" "$d/chain" "$d/rpc/members.tsv" >"$d/chain/run.log"
    diff -u "$p/offline.log" "$d/chain/run.log"
done
for f in normal.o wrong.o short.o may_unwind.o members.tsv; do
    cmp "work/counter-a/chain/$f" "work/counter-b/chain/$f"
done
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 python3 -B -m pytest -q tests/test_node115_consensus_nested_{arc_enum_drop,future_drop}_bytes.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to regenerate records.json. [Log](offline.log)
includes the generated member list digest.
