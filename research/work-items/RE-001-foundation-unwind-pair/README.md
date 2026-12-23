# RE-001 #3906 · Map promotions with two exceptional exits

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 16a103c42a. Do the deque conversions reached by the 176-byte
insert and a 96-byte request row retain both cleanup paths? Can the
same record layout account for the loader reached by the insert?

## Observations

All addresses are ELF virtual addresses, ends exclusive. Each row
compares one whole .text FDE with one post-ThinLTO STT_FUNC. The
direct E8/E9 scan finds one incoming call and the masked body
search finds one FDE for each.

| Role and range | Caller FDE → site | Raw equal | Outside fields | LSDA bytes |
|---|---|---:|---:|---:|
| Record bulk_push 0x1d090e0..0x1d09a3e | 0x23a1f10 → 0x23a1ffa | 2244/2398 | 2242/2242 | 100 |
| Record promotion 0x23a1f10..0x23a20bd | 0x2dc17f0 → 0x2dc1946 | 384/429 | 381/381 | 48 |
| Set promotion 0x23a3320..0x23a34c0 | 0x2e20050 → 0x2e20211 | 372/416 | 368/368 | 48 |

Three relocation-qualified ranges, zero raw-identical or unmatched
in this set. 3,000/3,243 raw and 2,991/2,991 outside 63 fields.
CFI and all 196 exception-table bytes agree. Only rust-alloc
dependency credit. No gate changes.

Both builders call their own vector cleanup twice in the exception
paths and both reference panic_in_cleanup via 0x64df4c0 twice. The
sort slots 0x64e5258 and 0x64e52c0 resolve to 0x4f42d00 and 0x4f377f0.
In the record builder the qword 0x8000000000000001 goes to stack
offset 0x48. In the set builder the byte 3 goes to stack offset 0xb8.
The latter's insertion sort compares 32 bytes at 0x26d1715..0x26d1723.

## Interpretation and limits

[types.rs](types.rs) uses a u64 key and adapts the
[176-byte insert witness](../RE-001-foundation-insert-2dc17f0/)
with a vector and an additional word in the nested buffer model.
The second probe pairs a 32-byte key with the
[set layout](../RE-002-node115-btree-owned-values/) that has a
BTreeSet at value +8 and a bool at +56. The two stores are consistent
with nested optional state in the sorted iterator. The request
[caller](../RE-008-node115-vote-time-emulation/) and the row widths
support these layouts. Original fields and private types remain unknown.

The five-unit downstream build reproduces both promotions, both
insertion sorts and both immediate cleanup bodies outside relocations.
The record and set collectors measure 926/987 and 1109/1172 bytes
(source/target), and the loaders 2414/2398 and 4125/2616. The
three-unit [ring probe](../RE-002-node115-alloc-ring-row-units/) gives
the 2398-byte loader and its 94-byte dedup cleanup. Its two distinct
Record drop symbols are each 402 bytes against 185 at 0x26b08f0
and 0x1c5cef0. Its iterator drop is 122 against 194 at 0x2825260.
The stand-ins do not establish sender or container destruction.
Next isolate the 987-byte collector at 0x237fcd0.

[census.py](census.py) checks the four-byte PC32, PLT32 and GOTPCREL
fields, -4 addends, opcodes, destination lists, relative resolutions,
memcpy and memmove imports, unwinder slot, assertion strings and
panic locations. No vtable operand identified. [Records](census.json)
preserve raw differences, operand bindings, unwind and helper results.
Every one of 25,944 single-bit changes, all operand redirects, one-byte
shifts and one-byte length changes are rejected. Six downstream units
give 631 and 406 bytes for the two promotions. Five ring units give
2418 bytes for the loader. These negative bodies are retained. No
linked layout, recursive helper or whole-ELF identity claim.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, Python 3.12.3
with assertions, pyelftools 0.33 and Capstone 5.0.7. The [build](build.sh)
uses rustc 1.95.0, sysroot only, ThinLTO, overflow checks and a no-op
linker or object-only output. The allocator and comparison reuse the
MIT [map promotion](../RE-001-foundation-map-promotion/) experiment.
No captured or probe program runs. Two builds must agree on downstream
and ring object hashes.

```sh
p=research/work-items/RE-001-foundation-unwind-pair
d=work/unwind-pair-replay
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" > "$d/replay.log"
cmp "$d/replay.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rebuilt with l1_map.rs at 59acb350b5, remapping the checkout root to
`.` for stable panic paths. The probe object hashes changed. All archived
function bytes, field offsets and destinations stayed identical. ThinLTO
local symbol suffixes can change with the object hashes.
