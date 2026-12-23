# RE-007 #3916 • rank scan row ownership across collection and unwind

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `ad6844e07f14ab6dfd197ca8284240c0fc5a440e`. Worker new23-child-risk-051.
Only this packet changes. It adds a static verifier, raw output, these notes and a relative manifest.

## Question and result

Who releases the scored rows after the fold hands them to the unmatched
729-byte caller at 0x3d9e0b0? The answer depends on which reserve call
unwinds. The two calls go to the same routine but their landing pads
receive different live data. The output vector remains the responsibility
of the enclosing map collector in both cases.

The [rank scan](../RE-007-node115-risk-rank-scan/README.md) established
the fold and bridge and reported a 713-byte rebuild for this caller.
[Parallel dedup](../RE-001-i3912-l1map-par-dedup/README.md) describes the
dispatcher and sort. This packet binds their interface to the actual
exception tables and the separate list destructor. The child crate
`src/node115-risk-rank-scan/rows` has no dependencies. The parent takes
the address of push_scored. Its recorded fold object has a rows-qualified
RawVec grow_one relocation at +318. This is a build edge. There is no
claim that a function named push_scored runs in #115.

## Observations

* The direct calls run from 0x3c6dc80 to the dispatcher, from 0x3d9e145
  to 0x3ebe180 and from the bridge to 0x3914de0 and 0x35c3520.
  The rank call at 0x3914ebf has pad 0x3914f70 using live rbp/rbx.
  The growth call at 0x3914f1c uses GOT 0x64e8cb0, relocated to
  0x43bbe90 with alignment 8 and size 56. Its pad 0x3914f5c reloads
  capacity and pointer from the passed stack vector before joining
  the same nonzero-capacity release. The distinction comes from LSDA
  0x2d3874, independent of the relocation comparison.
* Completion at 0x35c3520 writes three vector words then clears 16
  bytes of links. Its allocation error call leads to 0x35c35e0.
  The dispatcher walks +24 links and adds +16 lengths. The carry path
  references the relocated core iter/traits/accum.rs location 204:1.
  That call and the aggregate reserve at 0x3d9e32e both select
  0x3d9e36e, passing the intact list at rsp+40 to 0x4591d90.
* After detaching a node, the dispatcher has already released its
  40-byte storage at 0x3d9e240. The reserve at 0x3d9e2bb selects
  0x3d9e338 instead. It reconstructs head, tail and count at rsp,
  conditionally releases the detached allocation using rbx times 56,
  then drops only the remaining list. Both drop calls have action 1
  and landing pad 0x3d9e383. On normal append, memcpy receives length
  times 56, destination length advances, and the buffer release uses
  capacity times 56. The registered 40-byte row peer 0x3d9d170 also
  has two reserve pads but calls 0x45923e0 for both drops.
* The outer call at 0x3c6dc80 passes rsp+80. Its own pad 0x3c6dd9c
  uses that vector's capacity and pointer for a separate conditional
  release. All checked release slots resolve to 0x635de30.

## Evidence limits

The scored tuple, vector fields and list ownership are inferences from
the child type, registered bodies and instructions. These paths establish
cleanup routing if unwinding occurs. They do not establish that either
reserve fails on reachable inputs. The per-chunk capacity check may be
redundant after aggregate reservation. No captured code was executed.

The verifier rereads the existing rank scan and RE-002-node115-rayon-bridge-jobs
object excerpts. Fold raw differences are 15/431 bytes in four recorded
four-byte fields and list drop differences are 4/157 in one. Zero differences
outside these fields. The drop rebuild names _rjem_je_sdallocx while the
target slot points to the registered _rjem_sdallocx. Symbol identity remains
open. No new Rust, byte placement, whole-function match, coverage or gate
credit. Coordinator candidate for caller evidence is 0x3d9e0b0..0x3d9e389
with LSDA 0x30a9f4. The previous 16-byte extent gap remains.

## Offline replay from repository root

Uses the existing authenticated work/index/node-115-fde.tsv for lookup.
The verifier reads CIE encodings, FDE bounds and LSDA pointers directly
from ELF, checks branch boundaries and selected call and data flows.
It decodes 12 call-site bindings across five tables. Two in-memory
corruptions substitute valid but incorrect pads for growth and chunk
reserve. Both must fail the routing check after successful decoding.

```sh
set -e
p=research/work-items/RE-007-node115-new23-child-risk-051-proof
python3 "$p/verify.py" > work/051-replay.log
cmp "$p/offline.log" work/051-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Preflight make doctor passed. At 8833ec0d4ced1464d27f3c704c078e0b3067a8c1
make verify exited 2 with "verify_packets: Packet file digest mismatch: src/node115-frame-stream/src/lib.rs".
After sync to 989d665b6bf56d0d1cff0bdaa12b744fb720b766 the 60 s and
300 s attempts timed out during tools/verify_packets.py after import checks.
No repository-wide pass claimed. The packet replay is isolated.
