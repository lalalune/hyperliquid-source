# RE-004 #3908 · node #115 · asset keys in raw action 2

Linux AMD64 ELF `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Focused tests on `8833ec0d4ced1464d27f3c704c078e0b3067a8c1`. All addresses are ELF VAs.
This packet adds a static verifier, its raw log, this explanation and a manifest.
No production edits, new compiled excerpts, coverage increments or gate requests.

## Which key does the caller actually consume?

The child `src/node115-assets-l1map-key-chain/l` supplies `keys::ck_b` via
`exercise_all` in the existing recon build. Its u64/V40 model accounts for
the collector's row size and reference width. **It fails at the out-of-line
tree projection.** A reference occupies eight bytes regardless of pointee.
The two node steps return addresses for **24-byte keys and 24-byte values**.
The consumer treats the key as a name with pointer and length at +8 and +16.
Use this as a data binding for the child, without inferring the source type
of the value or declaring that the key must be Rust String.

The previous RE-007-i3916-assets-l1map-key-chain packet lists callers and
masks the next calls. RE-001-node115-alloc-l1map-key-extend models a different
key for the append body. RE-001-node115-ring-span describes the descriptor.
RE-010-node115-dex-disable-precedence/authorization-emulation labels tag 2
SetOracle and stops before the recheck. The parser windows are registered
by action-dispatch. This check connects the two maps and the additional map
to that recheck through both collector copies, including the tree layout.

## Observations

| Dispatcher | Collect call | Append call | Recheck call | Registry offset |
|---|---|---|---|---|
| 2c47660 | 2c47e99 | 2c4826f | 2c485e7 | 7c0 |
| 55aca20 | 55ad258 | 55ad62f | 55ad9a7 | 1330 |
| 55b2720 | 55b2f58 | 55b332f | 55b36a7 | 7c0 |

* The two signed relative tables select the raw-2 payload and selector 9.
  The first lookup uses action +0x50/+0x58. The dispatcher bounds the
  counts at +0x20 and +0x40 by 10000. It passes action +8 and +0x28 to
  the same iterator constructor. The first 72 bytes move from stack +0x70
  to +0xf0, immediately preceding the second descriptor at +0x138.
  The collector writes the vector to +0x190.
* On the one-extra-map path, the count at action +0x70 is one. The caller
  passes the map at the pointer from +0x68 through the same constructor,
  copies the result to stack +0x250 and extends the **same** vector.
  Its pointer and length at +0x198/+0x1a0 survive via R13 and stack +0x30
  on the enabled owner branch. Each loop iteration passes one pointer in
  RDX to the parser. Length above 100 branches to status 0x158. After
  parser status 0x1a2 the caller compares the returned row's +0x50 qword
  with the first lookup row's +0x50. Equality advances to the next slot,
  mismatch selects 0xf8. PDI and coin name are contextual interpretations.
* Each collector has four calls tagged V40 Iter::next in the prior object.
  The corresponding extend calls the same target. At 0x238b9c1 and
  0x5137bf1 the instructions in offline.log compute RCX = 3*i,
  RAX = base + 8 + 8*RCX and RDX = base + 0x110 + 8*RCX.
  Both strides are 24 and the column separation is 264 = 11*24.
  The collector retains RAX, with ring advances of 48. A u64 key would
  advance by 8 in a separate tree key array. This disambiguates layouts
  that the 48-byte ring and 8-byte vector slot alone cannot distinguish.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7 x86-64 detail mode and repository ELF/FDE
parsers. Only static reads of the pinned node. No native execution.

```sh
p=research/work-items/RE-004-node115-new23-child-assets-030-proof
python3 "$p/verify.py" >work/030-replay.log && cmp work/030-replay.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-007-i3916-assets-l1map-key-chain/verify.py
python3 -m unittest tests.test_assets_l1map_key_chain_115
```

The verifier walks decoded branches under the stated path assumptions from
each actual FDE entry through the loop back edge. Each witness covers 212
instructions (979 bytes). The latter two differ from the first in 42 and
40 raw bytes. The trace comparison abstracts branch destinations to direction
and outcome, RIP table loads to table roles, calls to ordinal and the checked
registry addend to its role. Targets and table entries are checked separately.
Replacing the raw-2 input table word with the adjacent raw-3 word must fail
the arm check on each path, independently of the digest. No ELF edits.

Prior bodies compared directly against the node differ in 39 and 38 bytes,
including 12 and 16 in next fields. Only the prior 11 four-byte PLT32/GOTPCREL
fields per body are allowed to differ. All destinations are redecoded, with
GOT addresses identifying slots only. No operands are linked into the object.
The log also reports unmasked peer differences. No new dependency claim for
serde, rmp, rmp-serde or serde_json follows from these iterator calls.

The prior verifier passed with six rejected controls, and all three focused
unit tests passed. make doctor passed. make verify stopped in verify_packets
on a digest mismatch in src/node115-frame-stream/src/lib.rs on the focused test revision.
Earlier on f9da05f51bbdb6ffc24375b003743eac78660f8a it stopped on
src/node115-agent-erase-state/nonce.rs. Neither file is in this change.

This is one static path per dispatcher with successful helper returns assumed.
No proof of all authorization routes, exact nominal types, full helper linkage
or entire dispatcher equivalence. A next check would trace the value column
through an independent price consumer. Coordinator candidate is the three
caller-to-key bindings above, with zero new full-body windows.

Final packet replay and manifest check on parent `989d665b6bf56d0d1cff0bdaa12b744fb720b766`.
