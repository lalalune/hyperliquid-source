# RE-008 #3926 · Identify the second vote iterator through its KV helper

Linux x86-64 node #115 consensus dependency, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `98a95479024418e2a667ad371a0d41f5fb7eebf0`. MIT replay, Rust
alloc MIT OR Apache-2.0. Static comparison and independent host tests.

## Reproduce

At repository root with work/ present, rustc 1.95.0, binutils 2.42,
Python 3.12.3, run

```sh
d=research/work-items/RE-008-node115-checked-selected-fold/no-voter-edge
python3 "$d/replay.py" >work/nv3926.log
diff -u "$d/offline.log" work/nv3926.log
```

The replay specializes [votes.rs](../vote-inputs/votes.rs) in work/
by importing the empty enum from hard_quorum_policy.rs. It adjusts
relative imports and uses rustc path remapping for the random work
directory. Without that remap the combined object hash varied across
runs. No target bytes are compiler inputs.

## Evidence

Change types: non-ui

Proof of change: node115-dcopy-37cd3f0 described a duplicate iterator
with one unresolved difference at +0x127. The previous vote-inputs
build matched its code but used a local empty enum. This replay follows
the exact symbol from each call, including the leaf helper among four
same-sized instantiations. All four FDEs compare in the same object.

| ELF VA | raw equal | outside fields | resolved |
|---|---:|---:|---:|
| 0x36874e0 | 522 | 516 | 548/548 |
| 0x37cd3f0 | 292 | 292 | 316/316 |
| 0x35c1da0 | 202 | 202 | 202/202 |
| 0x34affe0 | 11 | 11 | 19/19 |

The parent calls the iterator at 0x36876b4. Its E8s at 0x37cd50e
and 0x37cd516 lead to next_leaf_edge and into_kv. The latter forms
0x797d20, loads 71 into ESI and calls through 0x64e1f18 (RELATIVE
0x1680c90). Rust generates exactly the target message naming
`hard_quorum_policy::NoVoter`. The local enum generates 56 bytes
naming `votes::Never`. This ties the uninhabited key to this call
path. The value's source type and original crate graph remain inferred.

Runtime logs: [offline.log](offline.log) records both byte streams,
source hashes, FDEs, dynamic slots, Location data, diagnostic and
object digest. Text offsets subtract 4096, Location offsets subtract
8192 and message VA equals file offset. Only the 16 four-byte fields
use signed destination minus field VA minus four. No data masks.

Test results: Two identical builds and repeat replay, five passing host
tests, four entry and 16 relocation flips rejected, 71 message mutations
rejected. No invalid Rust values constructed. Base checks on the initial
checkout failed at verify_packets on src/node115-frame-stream/README.md
and byte_progress.py:390 on unpinned comparison evidence.

## Limits and controller handoff

Refine the existing node115-dcopy-37cd3f0 label with this NoVoter
witness and +0x127 binding. Keep the existing byte denominator. No new
registration or gate requested. Panic implementation, unwind metadata,
other parent callees and full consensus identity remain open. Next bind
the first map collector at 0x451db50 to the checked policy build.
