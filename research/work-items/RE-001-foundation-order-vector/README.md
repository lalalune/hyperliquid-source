# RE-001 #3906 · Vector-to-tree collection for two order builders

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 2911f2cf6a. Can both 224-byte row paths be reproduced
including the cleanup where the [earlier spot probe](../RE-001-node115-spot-orders-27f5810/)
emitted 25 extra bytes?

## Observations

The following are complete .text FDEs in ELF virtual addresses, ends
exclusive. The direct E8/E9 scan found two calls to each. The callers
were previously compared in the [row collection](../RE-010-node115-l1map-row224-collect/)
and [order builder](../RE-001-node115-order-builders-2d9de90/) packets.

| Range | Model | Caller FDE → site | Raw equal | Outside fields |
|---|---|---|---:|---:|
| 0x23a26f0..0x23a2868 | Value | 0x2cfd920 → 0x2cfd9c7, 0x2d9de90 → 0x2d9dfc3 | 342/376 | 340/340 |
| 0x23ac770..0x23ac8e8 | Spot | 0x2cfcad0 → 0x2cfcb77, 0x2d9e0c0 → 0x2d9e1f3 | 342/376 | 340/340 |

Both compile as distinct post-ThinLTO STT_FUNC symbols. Their unlinked
text is identical and stored once in [bodies.bin](bodies.bin). The
whole .text FDE search finds only this pair under the masks. Three
destinations distinguish them even though swapping the bodies would
pass a masked comparison.

| Role and field | Value | Spot |
|---|---|---|
| Vec collection +0x17 | 0x22ce0d0 | 0x22ce530 |
| bulk_push +0xcf | 0x1ce1710 | 0x1d2bcd0 |
| driftsort_main +0x158 | 0x64e5280 → 0x36ec220 | 0x64e55a0 → 0x36eefe0 |

[census.py](census.py) checks all nine four-byte PLT32 or GOTPCREL
fields per body, their -4 addends, opcodes, symbol roles, direct VAs
and GOT resolutions. The common unwind exit uses the _Unwind_Resume
JUMP_SLOT at 0x64ee178. CFI programs and both 28-byte exception tables
agree. [Records](census.json) include raw differences and helper results.
At each VA the verifier rejects shifts and length changes of one byte,
all 3,008 single-bit mutations and a changed destination in every field.

## Interpretation and limits

The [model](types.rs) uses the MIT [insert layout](../RE-001-foundation-insert-2dc7250/)
and a transparent wrapper to instantiate two BTreeMap::from_iter paths
from Vec::IntoIter. The value is 216 bytes with a 208-byte payload.
The private Rust types and compiler configuration remain inferred.
The allocator and verifier reuse [map promotion](../RE-001-foundation-map-promotion/).
With the default inliner both instances emit 401 bytes, differing
first at +0x161. An LLVM inline threshold of 400 reproduces the short
cleanup with the vector drop and unwind resume in both cases.

Two relocation-qualified ranges, zero raw-identical and zero unmatched
in this pair. Across the two physical targets 684/752 bytes agree raw
and 680/680 outside 18 checked fields. Only rust-alloc dependency
credit, with one distinct source body. No gate change. Both Vec
collectors and the shared insertion sort at 0x26c8a00 agree outside
relocations. Local bulk_push is 2,728 bytes against 1,791 and vector
cleanup 238 against 211 at 0x242d820. Those helpers have separate
registry evidence. No data or vtable relocation occurs in these two
bodies. Linked addresses, allocator behavior, recursive helper identity
and whole-ELF equivalence remain open. Next isolate the cleanup
specialization shared by the two collectors.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, Python 3.12.3
with assertions, Capstone 5.0.7 and pyelftools 0.33. [build.sh](build.sh)
uses the rustc 1.95.0 sysroot, seven downstream codegen units, ThinLTO,
overflow checks, and a no-op linker. No captured or probe program runs.
The verifier requires equal downstream object hashes in two builds and
rechecks the default-inlining control. See [offline.log](offline.log).

```sh
p=research/work-items/RE-001-foundation-order-vector
d=work/order-vector-replay
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" > "$d/replay.log"
cmp "$d/replay.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
