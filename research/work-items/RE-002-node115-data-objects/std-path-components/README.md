# RE-002 #11363 · Do both Components methods share a single failure binding?

Foundation / rust-std and core. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 673b5332ad6c1d0e8860f01dc7593372cf4a4ccb. Static only.

## Evidence

Change types: non-ui

Proof of change: Existing data windows compare four node115-lib-deplocation
objects. Existing text entries cover the three functions below. This
probe links the two std functions, four Locations, merged filename,
GOT and core callee together. It adds five previously uncovered RELATIVE
comparisons. Propose only .rela.dyn [0xfbbf8,0xfbc58) in four 24-byte
records and [0x134bf8,0x134c10). Use ELF VAs throughout.

| Location in path.rs | LEA into RCX | Structure | Record | Indirect call |
|---|---|---|---|---|
|785,44|0x5c8e7b5|0x64c3720|0xfbc28|0x5c8e7c5|
|787,38|0x5c8e8a0|0x64c3708|0xfbc10|0x5c8e8ad|
|812,39|0x5c8eaf1|0x64c36f0|0xfbbf8|0x5c8eb00|
|800,39|0x5c8eb06|0x64c3738|0xfbc40|0x5c8eb10|

All four FF 15 calls use slot 0x64df570. Record 0x134bf8 binds
it to core slice_index_fail at 0x16817e0, also used by the previous
stderr packet at 0x5cad459. Components::as_path calls
parse_next_component_back directly at 0x5c8e9a6, 0x5c8ea06 and
0x5c8eaab. Names follow the compiler relocations. The filename reference
is an absolute relocation to .rodata.str1.1 +0x69c in each input
structure. The merged output offset is +0x8ab, yielding 0x4461a8.
The file has 71 bytes plus NUL. All four slots are zero on disk.

Runtime logs: records.json contains offline FDE rows, hashes, all compiler
relocations for the functions, initial and final link bytes, target bytes,
raw Locations and negative records. Decode linked.hex using window offsets.

## Reproduce

From root under Linux x86-64 with Python 3.12.3, binutils 2.42 and
rustc 1.95.0 (59807616e) including rust-lld. Use std-default-hook's
existing allocator release dependencies, libgcc and licensed rustc inputs.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/std-path-components
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/ipath11363.json
cmp work/ipath11363.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Test results: Two independent builds agree with ThinLTO, opt 3, 16 CGUs,
overflow checks and a PIE link ignoring unresolved symbols without
relaxation. Moving the GOT origin from 0x64d0000 to 0x64df458 moves
the shared slot from 0x64d0118 to the observed VA. Both initial callers
differ in six bytes each. The final complete FDEs at 0x5c8e790 (291)
and 0x5c8e8c0 (598) match without masks. The 200-byte core FDE has 19
different bytes, all inside nine PC32/GOTPCREL fields of four bytes each.
The other 164 match. The initial pool at 0x430000 preserves all Location
bodies but misses every addend. Final origin 0x4458fd matches. The
initial GOT record misses the slot address. All five final records
match raw (120 bytes). Ten endpoint mutations fail.

## Results and limitations

The placement is conditional on one filename and one GOT anchor. It does
not establish the global link order, all core helper bindings or a gate.
Next resolve the three distinct format references in slice_index_fail
at 0x1681814, 0x1681859 and 0x1681894 and its Display slot 0x64e0a98.
