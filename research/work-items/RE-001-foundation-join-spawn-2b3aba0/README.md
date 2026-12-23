# RE-001 #3906 · Spawn and output reader for initial_slow_state_for_join

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2911f2cf6a and the [two marker spawns](../RE-002-marker-blocking-pool/).
Foundation allocation for Tokio 1.53.1 dependency code only.
No first-party claim on the startup future, its worker or its state.
No gate change.

## Evidence

What explains the third blocking handoff in [the startup future](../RE-012-node115-startup-end-height/)
at ELF VA 0x2b41b70? The instruction at 0x2b425bd loads the 27 bytes
at 0x60601e naming initial_slow_state_for_join. The caller copies 848
bytes, passes 0x6447158 (base/src/lu.rs line 116 column 5) and calls
0x2b3aba0 at 0x2b4261c. The handle stored at RBX +0x3f0 becomes
the second argument to JoinHandle::poll 0x2e4aae0 at 0x2b42641.

The spawn copies 0x350 bytes to the stack at +0x4f4, sets task state
0xcc and installs table 0x6449fb0. It copies 0x354 bytes from stack
+0x4f0 into +0xbc and requests 0x400 bytes with flags 7. The 0x400
byte copy precedes Spawner::spawn_task through 0x64e7718. The seven
relative table entries and three words 912, 32 and 48 agree in role
and layout with the object. At 0x2e4ab7a the join poll dispatches
through +24 to 0x2b16700. The reader computes Cell +0x390, calls
can_read_output via 0x64dfe80, then on success copies 0x358 bytes
from +0x38. It sets the Stage tag to 2 and expects the prior tag
to be 1. The failure message and core.rs line 427 column 22 agree.
On the release slow path 0x2b42697 uses +32, targeting 0x2b18da0.

## Waker binding on two conditional paths

The [park table](../RE-001-node115-lu-qtable-slot8/) at 0x64c6ef8
is loaded twice by 0x2ae1690. At 0x2ae1985 the waker pair at
RSP +0x20 is referenced from +0xb0. At 0x2ae1e1d the pair at
+0x38 is referenced from +0x2e68. The [path checks](context.py)
follow the address passed in RSI, then RDX, to the join call.

| Root call | First callee | Second callee | Third callee | Call into 0x2b41b70 |
|---|---|---|---|---|
| 0x2ae1a47 | 0x2ae41e0 | 0x2aeaef0 | 0x2af0660 | 0x2af0a5f |
| 0x2ae1eeb | 0x2cde430 | 0x2cb6500 | 0x2cbbbe0 | 0x2cbc06b |

At 0x2b41b81 R14 receives RDX. The selected path through case 2
of the switch at 0x2b41e20 retains R14 until 0x2b4263e. JoinHandle
poll dereferences the Context at 0x2e4ab6e and passes the waker
to the reader. On the first installation branch of can_read_output,
0x5cdb27b calls slot zero. For this table it reaches 0x5cfdce0,
which increments the count and returns the same table and payload.
The stores at 0x5cdb29d and 0x5cdb2a1 place that pair at trailer
+16/+24, hence Cell +0x3a0/+0x3a8. Slot +24 resolves to 0x5cfd5e0.

These are selected control-flow paths, conditional on the branches
and switch indices in offline.log. The verifier checks register
writes and explicit RSP-relative stores between saves and restores.
It assumes normal returns, SysV register preservation and no
mutation via aliases. Feasibility, retries, the separate current-thread
caller and other wakers remain open. No new table or helper credit.

## Model and controls

In poll 0x2b1df60 the instruction at 0x2b1e108 stores 2 at +0x40,
then compares the old word to 2 and copies the remaining 840 bytes.
Capture cleanup 0x2a9fba0 loads +0x320 for 0x2ac3a80, takes the
address at +0x328, decrements a count through +0x30 and passes +0x40
to another cleanup. The [Rust model](large.rs) uses a two-variant
word, an Arc and owned groups at these offsets. It returns a Box
because the reader's success cleanup and capture cleanup both pass
a single pointer to 0x2ac3a80. The groups and Box contents are
layout probes. Their types and the real state operation remain open.

The plain control replaces the Arc and middle owned group with words,
preserving size and alignment. It still produces the same spawn,
but the reader is only 372 bytes. In the owning build the reader's
cleanup at 0x2b1685c checks the tag before dropping the saved Stage.
The reader's own relocation selects the 188-byte Stage at 0x2aaf100
and all its non-field bytes agree. The Cell at 0x2ab1410 agrees
outside fields but its local Stage is 189 bytes. The capture drop
is 377 versus 141 bytes, and the Box drop is 166 versus 3,464.
These misses are retained in [offline.log](offline.log). No helper
credit. The object table's raw reader jumps through a five-byte
forwarder to Harness::try_read_output. The latter is compared with
the complete target body. No placement claim on the forwarder.

## Comparison

| Exclusive VA range | FDE | LSDA | Raw | Equal outside fields | LSDA bytes |
|---|---|---|---|---|---|
| 0x2b3aba0..0x2b3ae7c | 0x1182844 | 0x265c5c | 644/732 | 644/644 | 80 |
| 0x2b16700..0x2b1687b | 0x117df4c | 0x262014 | 332/379 | 331/331 | 52 |

Two builds agree on 976 raw bytes of 1,111 and on all 975 bytes
outside 34 four-byte fields with addend -4. The spawn has 15
GOTPCREL, five PLT32 and two PC32 fields. The reader has six,
four and two respectively. [census.json](census.json) retains
offsets, symbols and target destinations. The CIE and FDE comparisons
separate the personality, CIE reference, PC and LSDA addresses.
All 132 exception bytes agree. Shift, length and one low-bit change
per byte fail. Redirecting the table or Cell to the marker instance,
the Stage to 0x2aade80 or the Box cleanup to the capture cleanup
passes field masking and fails resolution. Recursive helper bodies,
the 5,778-byte worker poll, erased calls and linked ELF remain open.
Next resolve the pointer-consuming drop at 0x2ac3a80 with its owner.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
binutils 2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The
shell task build supplies the locked offline inputs. build.sh appends
the new Rust probe to worker.rs and retains its future poll alongside
the two controls. Four codegen units, opt-level 3, overflow checks,
blocking rlib inline threshold 240 and ThinLTO driver. Static only.

```sh
p=research/work-items/RE-001-foundation-join-spawn-2b3aba0
m=research/work-items/RE-001-foundation-shell-spawn-2b3c9d0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in "$PWD"/work/slow-{A,B}; do
    bash "$m/build.sh" "$d"
    bash "$m/result.sh" "$d"
    bash "$p/build.sh" "$d"
done
bash "$p/build.sh" "$PWD/work/slow-B" --plain
python3 "$p/compare.py" work/slow-{A,B}/fields --plain work/slow-B/simple >work/slow.log
cmp "$p/offline.log" work/slow.log
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2b3aba0 --stop-address=0x2b3ae7c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2b16700 --stop-address=0x2b1687b artifacts/node/115/hl-node
```

Use --write on compare.py to rebuild bodies.bin and census.json.
