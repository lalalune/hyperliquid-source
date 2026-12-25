# RE-005 #3917 bridge invalidation conversion and cleanup in one build

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at ad57256cb8bdb283786f717dc0d89eaaab1ae9a2. Static ELF VAs only.

## Reproduce

Run from repository root with assertions enabled

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-joint-placement
bash "$d/run.sh" >work/joint.log
cmp "$d/offline.log" work/joint.log
sha256sum -c "$d/MANIFEST.sha256"
~~~

The MIT batch-8 probe uses the locked offline RE-009 harness dependencies.
Recorded with DEPS=work/bridge-eh.m3gdPA/1/release/deps and replayed with
DEPS=work/bridge-eh.VadKze/1/release/deps. Unset DEPS builds these from
source. Direct rustc 1.95.0 object emission, ThinLTO, two codegen units,
profile flags and input hashes in run.sh and offline.log. No captured execution.

## Evidence

Change types: non-ui
Test results: Two builds per run, identical logs across runs. Wrong stride, wrong destinations, dispatch mutations and frame corruptions rejected.
Proof of change: The previous caller frame check excluded the fold. Separate successful fold placement used a different caller. This replay binds the actual two PLT32 references in message_tokens to the same build's fold and vector destructor, follows recursive token cleanup and compares every relocation in all four bodies.
Runtime logs: [Complete target and compiler bytes, RELA, frame, dispatch table and register accesses](offline.log).

| FDE start | Role | Raw equal | Placed equal |
| --- | --- | --- | --- |
| 0x3da7c40 | array caller | 251/283 | 283/283 |
| 0x3d3a240 | message fold | 248/287 | 268/287 |
| 0x3d93f40 | vector drop | 169/192 | 192/192 |
| 0x3d8fae0 | token drop | 373/401 | 401/401 |

Use known target VAs for the four bodies. Resolve GOT slots by RELATIVE
addend, unwind by JUMP_SLOT and stub, and the drop table by its nine PC32
entries. Slot 0x64df498 resolves to 0x141e264 under the batch-8 binding.
The object calls it raw_vec::handle_error in both caller and fold. This
does not establish unique Rust source names. The indirect tail transfer
at 0x3d3a30a reaches sized free through 0x64df4a0. No masks.

## Result and limits

1041/1163 raw and 1144/1163 placed. The only remaining difference is
instruction order in [0x3d3a2a0,0x3d3a2b5). The compiler advances R15
before four moves and the target advances it after them. The moves
retain identical order and use RSP, RAX, XMM0 and XMM1. They neither
consume nor modify R15 or flags. No direct jump enters the interior.
With successful memory accesses and normal sequential execution, all
registers, flags and memory agree at the next instruction for equal
incoming states. Fault context and asynchronous observation are excluded.
No rescheduling or replacement bytes enter the identity score.

Retain the earlier separate fold match and existing text ownership.
Controller evidence for call relationships only, no new window, external
allocator identity, complete linker reconstruction or gate. Next isolate
the codegen conditions that schedule the increment after the stores
without losing the 283-byte caller.
