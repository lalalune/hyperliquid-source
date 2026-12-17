# RE-001 #3929 | Which code owns the Hardfork field reached by both replay writers?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, ends exclusive. Static analysis and compilation only.
This is a delta to [the clocked writer inventory](../RE-001-node115-clocked-writers/)
on its pinned snapshot. No gate requested.

## Evidence

The foundation writers at 0x50e8120 and 0x50e8540 both call the range serializer
and the same serde_core Result specialization. At 0x59f6d88 the Err path selects
0x5a72eb0. At 0x59f6e32 Ok selects 0x4faea70. The latter emits `n` from offset 0
and `last_block_hash` from +8. The helper at 0x5090aa0 tests a byte at the
field base, with the nonzero path calling the hex serializer at 0x5090b81.
The range at 0x4faed00 emits `after_round` from +32 before `until_block_hash`
from 0. Its existing ABCI allocation is retained. These observations support
the optional hash and round fixtures in [diag.rs](diag.rs).

The consensus error function at 0x5a72eb0..0x5a758ec dispatches on a byte via
signed dwords relative to 0x939740. The [earlier inventory](../RE-008-node115-consensus-owned-inventory/)
found the names. Here the compiled table and the ELF table independently
resolve every tag to its first name operand. All 46 names, lengths in the
target, and the permutation of arms agree. Tag 12 is a struct variant with
a `qc_round` field. Tag 37 gets its length at the shared suffix 0x5a745bb.
[comparison.json](comparison.json) preserves both bodies, the raw target
table, all tag-to-PC and operand mappings and the object offsets derived
from section relocations.

For tag zero the calls at 0x5a72fa4 and 0x5a72fc5 use fields at +8 and +24.
The first passes `hardfork` to 0x50878e0. The second passes `expected` to
0x5ab1af0, which tests the compound state and supplies a constant length of
eight before jumping to the **same** 0x50878e0 at 0x5ab1afd. Its only
observed caller is this arm. The panic path uses 0x64baed0, serde_json
src/ser.rs line 747 column 42. The map writer uses 0x64a1ea0, line 641
column 42. Both panic calls use slot 0x64df730. The map tail at 0x508799a
jumps to 0x4d6de30, which writes `version` and `round`. The corresponding
two object relocations in the arm resolve to the field and map symbols
from one build. The field tail selects that same map symbol and the map
tail selects the compiled Hardfork symbol.

## Implementation and comparison

MIT probe derived from the [RE-008 error layout](../RE-008-node115-consensus-loaded-result-drop-bytes/error/src/lib.rs)
(SHA-256 `161971b3bd0f096553f62eee9d25a74daf63fcb84bcfdec2b8051f666d44aa15`)
and the RE-001 clocked writer. It replaces the opaque Err fixture with an
enum and models the Hardfork and BlockTcQcRound fields as named fields.
The Result niche test at +8 now comes from an optional block hash. The
hash, address and IP representations are hypotheses. Type names and the
other payloads are provisional. The two clean builds give identical
comparison records, including the following complete FDEs.

| Start | End | Symbol role | Raw equal / bytes | Fixed equal | Fields |
| --- | --- | --- | ---: | ---: | ---: |
| 0x59f6ce0 | 0x59f6f93 | serde_core Result | 632 / 691 | 631 | 15 |
| 0x5ab1af0 | 0x5ab1b1c | serde_json variant field | 30 / 44 | 28 | 4 |
| 0x50878e0 | 0x5087a60 | serde_core map entry | 353 / 384 | 348 | 9 |
| 0x4d6de30 | 0x4d6df4c | Hardfork | 260 / 284 | 256 | 7 |
| 0x4faea70 | 0x4faeb8c | RPC status | 260 / 284 | 256 | 7 |
| 0x4faed00 | 0x4faee19 | Replay range | 257 / 281 | 253 | 7 |

1,792/1,968 raw bytes agree. All 1,772 fixed bytes agree. Only four-byte
PC32, PLT32 and GOTPCREL fields with addend -4 are excluded. The verifier
checks operand destinations, symbol roles, literal bytes, GOT targets,
panic source suffix and coordinates. The source path prefixes differ.
Non-pointer FDE bytes agree and none of these six has an LSDA. Every
single-byte low-bit flip and both one-byte extent changes fail. Changing
`expected` to `expected_version` removes the 44-byte instance and changes
the enum body from 10,480 to 10,485 bytes. A second map symbol has the
same 384 unplaced bytes but jumps to IPv4 serialization. Substitution
fails. The target has 150 members of that instruction shape. No propagation
to the others.

## Inventory and limits

The new 44-byte comparison removes one external candidate as a serde_json
dependency. The other five aligned comparisons overlap previous work and
are supplemental. No new first-party registration. The consensus review
set stays at 670 physical intervals, 170 raw, 461 relocation-qualified, one
unequal extent and 38 untested. Unallocated outgoing targets fall from
226 to 225. Across the eight sets, 9,816 intervals remain, 1,369 raw,
8,135 relocation-qualified, two separate placements, 15 unequal and 295
untested. The distinct external frontier falls to 1,845. Apply
`inventory.rows` in comparison.json to the pinned member and frontier
lists. These are review counts only, subject to inherited placement,
shared-source and indirect-call gaps.

The full error body differs by 332 bytes. In particular the two integer
arms at tags 40 and 41 share a formatting path in the probe. The target
calls distinct itoa instances at 0x54282a0 and 0x5a5d450. The two put
bodies remain unequal at 1,057/1,043 and 1,056/1,161 bytes. No partial
byte credit. The comparison leaves exact payload types, transitive callees,
unwind personality, linker placement, indirect calls and missing frames
open. Next isolate the two integer specializations and the direct call to
0x4e1c250 in tag 28.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc/Cargo 1.95.0. [build.sh](build.sh) uses the
RE-012 tuple-line-writers lock and itoa 1.0.11, vendored serde_json 1.0.154
with raw_value, ThinLTO release with overflow checks and 12 node codegen
units. Neither binary is run. Reuse the digest-checked scan if present.

```sh
p=research/work-items/RE-001-node115-consensus-error-fields
mkdir -p work
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for i in 1 2; do
    out=$(mktemp -d work/error-fields.XXXXXX)
    bash "$p/build.sh" "$out"
    python3 -B "$p/verify.py" "$out" > "$out/offline.log"
    diff -u "$p/offline.log" "$out/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
