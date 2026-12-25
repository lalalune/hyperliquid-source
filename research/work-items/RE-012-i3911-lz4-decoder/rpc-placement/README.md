# RE-012 #3911 RPC decoder placement

Transport, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference and replay base 78546968a61d04283fd863e2cf477aef9935eb7a.

## Reproduce

Use the [compressor prerequisites](../../RE-012-i3911-b-lz4-dictionary/compressor-placement/README.md)
for the archive and Python modules. Run from the repository root.

```sh
q=research/work-items/RE-012-i3911-lz4-decoder/rpc-placement
PYTHONPATH=work/lzproof/py python3 -B "$q/place.py" >work/lzproof/rpc.log
cmp "$q/offline.log" work/lzproof/rpc.log
```

## Evidence

Change types: non-ui

Test results: Two static replays agree. [Offline log](offline.log) includes the
prerequisite encoder replay, tools, hashes, RPC caller bytes and all fields.
The [parent](../README.md) supplies the two-build Rust 1.95.0 ThinLTO
48-bit allocator link, locked source recipe, operand classification and
unmodified rebuilt.bin. This step reuses that artifact without rebuilding
the decoder. No captured program executed.

Proof of change: ELF VA 0x5ab57d5 calls via RELATIVE slot 0x64e7790.
At the destination the FDE gives [0x477f8c0,0x4780322). The previous
link matched 2479 bytes raw. Now 2658/2658 agree with no masks. For each
of 46 fields the saved source operand already includes section addends.
Resolve the effective destination by role and subtract the new field end.
Use the previous 16 function placements conditional on full helper hashes,
unique GOT slots, dynamic imports and PLT order. Select duplicate core
locations nearest the encoder proof's LZ4 location median and duplicate
literal bytes nearest the unique limit message. This predicts even the
two memmove/memset slots and the shared sink at 0x477e5c0 without
consulting decoder target displacements. Role classification and helper
layout come from previous target analysis, so this is conditional placement.

Runtime logs: offline.log records 83 rejected wrong destinations including
all alternate occurrences and 2658 rejected single-bit changes.

## Results and limitations

Controller candidate node115-fp-transport-lz4-477f8c0 can use the placed
body for raw comparison with unchanged extent. No new denominator or
acceptance gate. Full linker layout, transitive callees and error vtables
remain open. Next compare complete decoder location objects and relocations.
