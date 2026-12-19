# RE-002 · drop of the 192-byte abci root value with an Option<Bytes> field

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of the target and of independently compiled code only. No captured executable ran.

## What the evidence shows

Four uncompared 31-byte functions (0x23106a0, 0x24b52b0, 0x57e4080, 0x5b24640; owner table: sysroot:core drop-slot leads) have identical bytes and no relocation fields. Each is the drop slot of its own vtable with size 192, alignment 8, and the same two methods: the abci root field visitor 0x37bed40 and root descriptor constructor 0x37bece0 (both registered under abci). The code loads a pointer at +0x28, returns when it is null, and otherwise tail-calls the function at offset 0x20 of that table with (+0x40, [+0x30], [+0x38]). That is the inlined Drop of bytes::Bytes (vtable.drop(&mut data, ptr, len)) behind the null-vtable niche of an Option.

[harness](harness/) is a crate with bytes 1.11.1 (the version that the node panic locations fix, see shared findings) and a repr(C) Root of 192 bytes that holds Option<Bytes> at +0x28 between plain words. [build.sh](build.sh) builds it with cargo and rustc 1.95.0 (release, overflow checks, one codegen unit) and emits the object. drop_in_place::<Root> is 31 bytes and equal to all four node functions byte for byte. [root_drop.py](root_drop.py) verify checks the bodies and the vtable words; output in [offline.log](offline.log).

## Registration

Four new windows, 124 bytes, raw-equal, research/byte-windows/abci-root-bytes-drop.json. Component abci (the vtable methods are abci root code), dependency rust-core (compiler drop glue; the Bytes drop is inlined from bytes).

## Not shown

The concrete node type is not identified. repr(C) and the plain words only fix the field offset; any type with the same layout and one Option<Bytes>-shaped field at +0x28 gives these bytes. Whether the field is Option<Bytes> or another enum that keeps its niche in the Bytes vtable pointer is not decided.

## Replay

    bash research/work-items/RE-002-node115-abci-root-bytes-drop/build.sh work/abci-root-bytes-drop
    python3 research/work-items/RE-002-node115-abci-root-bytes-drop/root_drop.py build work/abci-root-bytes-drop
    python3 research/work-items/RE-002-node115-abci-root-bytes-drop/root_drop.py verify
