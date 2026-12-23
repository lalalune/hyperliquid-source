# RE-001 #11362 · Direct-buffer L4 client order ID

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a747d586ae786ebd999f0996687b71811b3a8632. Scope is this directory.
Propose foundation / vendored-crates (rmp-serde 1.3.0) for one historical
unknown, ELF VA 0x260ee30..0x260eee9, FDE 0xd2ec7c.

## Evidence

The only direct E8/E9 reference in .text is a decoded call at 0x25de326
in the 1401-byte order writer 0x25ddf30. R8 points at +148, RDX at
0x5f15fd (cloid) and ECX is five. Writer +27 controls the key write.
Unlike the borrowed adapter at 0x260e230, no return-tag branch follows
write_str. Tag one skips the tag and passes 16 bytes and a 34-byte
buffer to the formatter. The absent case reserves at capacity, reloads
length and appends 0xc0. The result tag is 0x8000000000000004.
The replay also checks the earlier borrowed caller and formatter record.
The name Option<Cloid> is inferred.

## Reproduce

Run from repository root on Linux x86-64 with Rust/Cargo 1.95.0, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33. No capture or probe execution.

```sh
set -eu
p=research/work-items/RE-001-node115-function-owners/direct-cloid
for out in work/dc11362a work/dc11362b; do
    bash "$p/build.sh" "$out"
    python3 "$p/replay.py" "$out" > "$out/result"
    cmp "$out/result" "$p/offline.log"
done
```

## Implementation and comparison

The sibling MIT dynamic-cloid probe and lock are reused with Vec<u8>.
One codegen unit without a second reserve use produced 174 bytes.
A second reserve use for 168-byte rows keeps size and alignment dynamic.
It models compiler context only. Both fresh builds match offline.log.
169/185 raw, 185/185 placed. Only PLT32 +36/+110 to write_str,
+175 to reserve and GOTPCREL +99 to the to_hex_raw slot are placed
(destination minus field VA minus four). The slot's RELATIVE addend
is checked. Only one of 95 equal-length FDEs matches fixed bytes.
All 185 individual bit-zero changes fail, including 16 destination changes.
.text file offsets equal VA minus 4096.

Local write_str and reserve extents are 643 and 127 versus 650 and 142.
No transitive helper, indirect caller census, vtable, CFI, whole-ELF or
gate claim. Next resolve the adjacent Tif call at 0x25de2ff.
