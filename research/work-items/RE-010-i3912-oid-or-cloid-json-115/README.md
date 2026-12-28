# RE-010 / #3912 — JSON OidOrCloid at 0x421ad40

Component `action-wire` on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question was whether Rust can reproduce the complete 527-byte
buffered JSON reader at `0x421ad40..0x421af4f`. This addresses the
[open JSON comparison](../RE-008-i3912-oid-or-cloid-rmp-421af50-115/README.md)
and leaves all component gates unchanged.

## What the node shows

The FDE covers exactly 527 bytes. Each of the two Modify readers at
`0x399ec30` and `0x3a0f430` calls this function twice. The four call
displacement addresses are in [the replay](offline.log). The function
refers to the 58-byte untagged OidOrCloid error at `0x7c93c2` and tests
the first reader's result with `cmp rax, 1` followed by `jne`.

The compiled specialization identifies the buffered input as serde
ContentDeserializer with serde_json's Error. [The Rust reader](reader.rs)
tries the Oid newtype first, then Cloid against the same buffered value.
It returns the enum error when both attempts fail. This inference also
accounts for the called functions and literal below.

## Build controls

The [build](build.sh) reuses the MessagePack probe's types, allocator ABI
stand-in, outer Action and Modify readers. It replaces only the enum and
its Deserialize implementation in a scratch copy. It uses the locked
offline dependencies of the alternative action reader harness, including
serde 1.0.229, serde_json 1.0.154, rmp-serde 1.3.0 and rmp 0.8.14.
Rust 1.95.0 builds the probe with 16 codegen units, optimization level 3,
overflow checks and ThinLTO. No probe executable or captured code runs.

| Probe | JSON bytes | MessagePack bytes | JSON difference |
| --- | ---: | ---: | --- |
| Original derive | 525 | 498 | Tests only the low bit after the Oid call |
| Derive with MIR inlining disabled | 528 | 498 | Doubles AL before storing the variant tag |
| Explicit Oid projection with MIR inlining disabled | 527 | 489 | All 463 fixed bytes agree |

The last two builds use `RUSTC_BOOTSTRAP=1` for the probe invocations to
allow `-Zinline-mir=no`. The final reader explicitly projects the known
Oid variant after mapping it. This yields a constant success tag. Both
are compiler controls. The original author's source and compiler settings
are unknown. The projected build does not reproduce the 498-byte
MessagePack reader. Its earlier separate reconstruction stays in force.

## Comparison and limits

[object.bin](object.bin) contains unmodified object code. Of 468 equal
bytes, five fall inside the 16 four-byte RELA fields. Every other byte
matches. [check.py](check.py) verifies each field against a decoded
outward operand, checks repeated symbol bases, and evaluates S + A − P
using #115 destinations. [placed.bin](placed.bin) then agrees on all
527 bytes. The placements depend on the target. No independent link,
unwind-table or LSDA match is claimed.

| Operands in [records.json](records.json) | Destination | Result |
| --- | --- | --- |
| +85 | 0x3b2cd90 | Oid visitor, 197 bytes |
| +157, +398 | 0x4232440 | io error drop, 209 bytes |
| +228, +278 | 0x3b2a4c0 | HexBytes string reader, 289 bytes |
| +431 | 0x46f3240 | JSON custom error, 123 bytes |
| +448, +509 | 0x4233370 | Content drop, 445 bytes |
| +523 | slot 0x64df4c0 | panic in cleanup, 20 bytes |
| +129, +173, +322, +414, +494 | slot 0x64df4a0 | Allocator differs, 6 bytes versus 165 |
| +421 | 0x7c93c2 | Literal bytes agree |
| +517 | 0x63f0a50 | Unwind resume import, address only |

The first six rows cover nine calls with equal callee bodies outside
their own relocation fields. The rebuild recomputes these comparisons.
The short replay checks the stored results and the target extents.
It rejects a one-bit mutation at each fixed byte and a nonzero addend
in the object data at each of the 64 RELA byte positions.

## Replay from the repository root

Use a fresh relative output directory for the rebuild.

```sh
p=research/work-items/RE-010-i3912-oid-or-cloid-json-115
python3 -B "$p/check.py"
bash "$p/build.sh" work/oid-json-115
python3 -B "$p/check.py" --objects work/oid-json-115
```
