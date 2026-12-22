# RE-001 #3906 · A 136-byte row shared by two tree builders

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 94c21dc5ae. Does the 128-byte value layout inferred at
[entry 0x2db7800](../RE-008-node115-l1map-entry-layouts/) explain
the conversion it calls, including the shared bulk loader?

## Observations

Each row is a complete .text FDE in ELF virtual addresses, ends exclusive,
compared with one post-ThinLTO STT_FUNC. The direct E8/E9 scan found
the call sites below. Each masked body has just one matching FDE.

| Function and range | Caller FDE → call site | Raw equal | Outside fields | LSDA bytes |
|---|---|---:|---:|---:|
| bulk_push 0x1d04bc0..0x1d0581a | 0x23b0640 → 0x23b072c, 0x23ba050 → 0x23ba126 | 3043/3162 | 3042/3042 | 52 |
| Vec from deque 0x23776c0..0x2377c43 | 0x23b0640 → 0x23b066c | 1363/1411 | 1363/1363 | 16 |
| Tree from deque 0x23b0640..0x23b07da | 0x2db7800 → 0x2db7a30 | 376/410 | 374/374 | 28 |
| Tree from vector 0x23ba050..0x23ba1d4 | 0x2cfb930 → 0x2cfb9db | 354/388 | 352/352 | 28 |

Four relocation-qualified matches, zero raw-identical or unmatched in
this set. 5,136/5,371 raw and 5,131/5,131 outside 60 four-byte fields.
The shared bulk loader counts once. All 124 exception-table bytes agree.
Only the deque collector has a CFI difference. The object has four
extra trailing DW_CFA_nop bytes. Both streams are in [census.json](census.json).
Only rust-alloc dependency credit. No acceptance gate change.

## Layout inference and controls

The entry model has an owned byte buffer at value +80. The earlier
S128 model with ten leading words and a String there emits 407 and
385 bytes for the builders and 3,404 for the loader in the seven-unit
probe. At 0x23b06f4 and 0x23ba0ee the target stores the qword 3 at
stack offset 0x48. A two-variant repr(u64) field in place of the
first word of the value gives Rust an unused representation for
nested optional state. [value.rs](value.rs) preserves the 136-byte
row and String offset. The variant meanings and original field
types are unknown.

Adding just a third variant changes 3 to 4 at builder offsets +0xb9
and +0xa3. In the loader it changes 3 to 4 at +0x136 and +0x6eb, and
2 to 3 at +0x162, +0x17f, +0x236, +0x280 and +0x298. The collector
still matches. Its bytes alone cannot settle the tag. The verifier
checks every changed byte against the control build. It also rejects
all 42,968 single-bit mutations, ±1 shifts and lengths, and a redirect
at every masked operand.

## Helpers and gaps

The two builders use one compiled loader and the same insertion sort
at 0x26cf0b0 and cleanup at 0x242bee0. Both helpers, the Vec iterator
collector at 0x22c9410 and the dedup cleanup at 0x1c59d10 agree outside
relocation fields. The sort slots differ, 0x64e56d8 → 0x4f454c0 and
0x64e59d0 → 0x4f43120. The deque collector in this build is only 858
bytes. A separate three-unit [ring probe](../RE-002-node115-alloc-ring-row-units/)
using the same value gives the 1,411-byte match and also emits identical
unlinked bulk loader bytes and fields.

[census.py](census.py) verifies the -4 addends, PC32 data, PLT32
calls, GOTPCREL loads and calls, relative resolutions, memcpy and
memmove imports, panic strings and source locations, and unwind
resume through the PLT. The [records](census.json) retain destinations,
helper comparisons, raw differences and both unwind streams. No vtable
operand was identified in these ranges. Linked layout, recursive
helper identity, the application type, runtime behavior and whole-ELF
identity remain open. Next test this layout in the vector caller.

## Reproduce

From the repository root on Linux x86-64 with CPUs 0–4, Python 3.12.3
with assertions, pyelftools 0.33 and Capstone 5.0.7. The [build](build.sh)
adapts the MIT [TWAP experiment](../RE-001-foundation-twap-build/)
with the exchange E104 secondary instantiation. It uses rustc 1.95.0,
the sysroot, ThinLTO, overflow checks and a no-op linker. No captured
or probe code is executed. The verifier requires identical downstream
and ring object hashes from two builds.

```sh
p=research/work-items/RE-001-foundation-tagged-tree
d=work/tagged-tree-replay
bash "$p/build.sh" "$d"
python3 -B "$p/census.py" "$d" > "$d/replay.log"
cmp "$d/replay.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rebuilt with l1_map.rs at 59acb350b5, remapping the checkout root to
`.` for stable panic paths. The probe object hashes changed. All archived
function bytes, field offsets and destinations stayed identical. ThinLTO
local symbol suffixes can change with the object hashes.
