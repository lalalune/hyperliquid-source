# RE-001 #3916 · Three-element arrays in indented JSON

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Allocated to risk (part risk-p01) by address proximity. The code is
serde_core 1.0.229 `impl Serialize for [T; 3]` with the serde_json 1.0.154 pretty
serializer over `&mut Vec<u8>`, so it is registered as foundation, dependency vendored-crates,
like the two-element writers in [RE-001-node115-json-side-arrays](../RE-001-node115-json-side-arrays/README.md).

## Observations

| Writer | Caller | Site | Stride | Element writer | Element call |
| --- | --- | --- | ---: | --- | --- |
| 0x22e3e00..0x22e4157 | 0x29a0a50 | 0x29a0afa | 24 | 0x2569470 | (serializer, &elem): Vec collect_seq |
| 0x22e4160..0x22e44b7 | 0x2597d70 | 0x2597f1f | 32 | 0x2d17ac0 | (&elem, serializer): element serialize |

Each writer increments the depth at +24 with an overflow check (ser.rs 1979:9), writes an
opening bracket and a newline, then for each of three elements writes the indentation, calls
the element writer and sets `has_value`, writing a comma and newline before the second and
third element. Errors return early. Success calls the shared finalizer 0x2331920 with
descriptor 0x200, like the two-element writers. Element strides are the immediates at +0x112
(stride) and +0x1d4 (2 × stride). 0x2569470 is a registered collect_seq whose elements are
written as pairs of u64 (two itoa calls inside nested brackets), so the first writer element
is a 24-byte Vec of pairs. 0x2d17ac0 is a map writer; its key and value types are not
established here. 0x29a0a50 writes a struct with the one-character keys `u` (this array)
and `l` (0x29a0dd0).

## Implementation and comparison

[census.py](census.py) copies the locked MIT
[L4 harness](../RE-006-i3921-l4-snapshot-serialize/harness) into ignored scratch space under
`work/`, appends the RE-001 two-element carriers and pins plus this packet
[elements.rs](elements.rs) and [pins.rs](pins.rs), and builds with cargo 1.95.0 ThinLTO.
`pin::<[Vec<(u64, u64)>; 3]>()` and `pin::<[KindMap; 3]>()` keep each writer as a function
of its own. The two-element pins are needed: without them the finalizer has too few users in
the unit and is inlined (the writer then grows to 1086 bytes; scratch result, not in
offline.log). `KindMap` is a 32-byte layout carrier, not the node type; the writer body
depends only on the element size and the out-of-line call.

Two builds agree. Both writers: 802/855 bytes raw-equal, all 791 bytes outside the sixteen
four-byte ELF RELA fields equal, CFI equal. Relocation destinations are checked against #115
(reserve 0x231e050, finalizer 0x2331920, element writer, memcpy and overflow GOT slots, ser.rs
location 0x642dc00). The finalizer 0x2331920 is compared again (310/346 raw, 310 outside nine
fields, 17 direct users) and not registered here. Truncated bodies, flipped opcodes, the other
element layout body and redirected operands are rejected. The .text twin census finds no
other copy of either body.

These are relocation-qualified matches, not raw matches. The element writers 0x2569470 and
0x2d17ac0 are not reproduced by this packet.

## Replay

    python3 research/work-items/RE-001-i3916-json-triple-arrays/census.py

Without flags the script rebuilds, compares, and checks that bodies.bin and census.json are
current and that the registry pins them. `--record` rewrites them; `--register` upserts the
windows. [offline.log](offline.log) is the output of the replay.
