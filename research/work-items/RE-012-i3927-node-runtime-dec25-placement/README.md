# RE-012 #3927 · node-runtime placement, Linux x86-64 #115

Read-only target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New code is MIT. The bodies come from the original Rust object packets.
No captured executable runs. No gate or owner change.

| Original comparison | Start | Fields | Raw before | Placed |
| --- | --- | ---: | ---: | ---: |
| [Engines](../RE-009-i3910-storage-dec25-engines/README.md) | 0x5a6bfb0 | 72 | 2,117 | 2,364 |
| [Upload](../RE-009-i3910-storage-dec25-upload-check/README.md) | 0x50da0e0 | 38 | 1,353 | 1,500 |
| [Bootstrap](../RE-009-i3910-storage-dec25-bootstrap-finish/README.md) | 0x56467d0 | 60 | 2,328 | 2,520 |
| [Peer poll](../RE-012-i3927-node-runtime-dec25-wave3/README.md) | 0x2ae0920 | 70 | 2,335 | 2,619 |
| [Reachability poll](../RE-012-i3927-node-runtime-dec25-wave4/README.md) | 0x2ae6d70 | 151 | 4,093 | 4,692 |
| Same unlinked object, second placement | 0x2cb2570 | 151 | 4,092 | 4,692 |
| [NV reader](../RE-009-i3910-storage-dec25-nv-reader/README.md) | 0x5a806f0 | 113 | 3,355 | 3,732 |
| [Gossip RPC](../RE-009-i3910-storage-dec25-gossip-rpc/README.md) | 0x5a60a50 | 139 | 4,631 | 5,096 |
| Second gossip RPC function | 0x5a5ae00 | 22 | 453 | 531 |
| [Profiled wallet read](../RE-012-i3927-node-runtime-dec25-wave5/README.md) | 0x2a45950 | 72 | 3,340 | 3,628 |
| Total | | 888 | 28,097 | 31,374 |

## Inputs and limits

Use the original packets' recorded destinations. For PC32 and PLT32 the
signed displacement is destination minus the address after the field.
For GOTPCREL, resolve imported names and relative addends in the node's
dynamic relocations. For the four TLS loads, apply the documented
initial-exec to local-exec relaxation preserving r14 and use the recorded
thread-relative offset. No target instruction bytes are copied.

Five references have multiple possible GOT slots. The three engine
calls to 0x5a8c0f0 each have five candidates. Of 125 assignments, only
using 0x64e6eb0 for all three reproduced the target body digest.

The upload and gossip RPC functions refer to the same Display body at
0x1689420. Choosing by address alone fails at offset 3714 in the RPC
function. The [independent UTF-8 formatter analysis](../RE-009-i3910-link41/README.md)
distinguishes the u64 slot 0x64e0a98 from the usize slot 0x64df6c8.
The replay uses the original compiler symbols to select the corresponding
entry in that packet's prediction.json and verifies the dynamic referent.
The upload slot was also checked against the target digest in the first
placement experiment. These checks measure agreement with a specific
layout. They do not recover the original link order or prove the behavior
of the layout stand-ins.

## Verification

Run `python3 -B research/work-items/RE-012-i3927-node-runtime-dec25-placement/place.py`
and `python3 -B tools/run_tests.py tests --only tests/test_node_runtime_dec25_placement_115.py`.
The verifier also replays all eight original analyses. The tests change
each field independently, substitute other slots with the same referent,
change the TLS register and check that the original candidates are retained.
