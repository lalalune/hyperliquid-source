# RE-004 #3908 · Spot caller placement from sibling functions

Assets, Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9f273f26fdf8908f129bf7793a2a6fbc52fa7bd9. Static evidence only.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0 with LLVM
22.1.2. The sibling check.sh builds the standalone spot_gate.rs twice
and tests the linked Rust. No new dependencies or captured execution.

```sh
p=research/work-items/RE-004-node115-order-band-source
d=$p/spot-gate-body
l=$p/spot-gate-placement
mkdir -p work/i3908
sha256sum -c "$d/MANIFEST.sha256"
bash "$d/check.sh" >work/i3908/body.log
cmp "$d/result.log" work/i3908/body.log
python3 -B "$l/place.py" >work/i3908/place.log
cmp "$l/result.log" work/i3908/place.log
sha256sum -c "$l/MANIFEST.sha256"
```

On the base, additionally run `python3 -B "$l/place.py" --check-overlap`.
The registry root and all its shards had no overlapping node115 interval.
That optional check is expected to fail once registered.

## Evidence

ELF VA [0x3c0f840,0x3c0fb01) covers the full 705-byte FDE. The previous
FDE [0x3c0f670,0x3c0f83e) independently supplies four PLT32 destinations
in order (hash, route, hash, asset). The three distinct registered
vendored Rust bodies are rechecked over 371, 244 and 244 bytes. They
remain separate dependency credit. The preceding function also loads
the two location records and uses one GOT slot 0x64df620 relocated to
0x1680cbf. Its LEAs distinguish 17 identical spot locations and five
indexmap copies. See result.log for instruction bytes and record tails.

Map the compiler's token and lookup bounds sites to spot_meta.rs:590:25
and indexmap/src/map.rs:762:26 respectively. This is an explicit source
location substitution. Compiler file names and line numbers differ.
The seven numeric references use exact constant object contents at
addresses selected by the perpetual caller [0x4488300,0x44883e3).
The conversion MOVQ reads eight bytes of a 16-byte compiler constant.
The spot body's own operands supply none of these address selections.

## Implementation and comparison

Apply S + A - P to all 15 ELF64 RELA fields with A = -4, using the slot
address for GOTPCREL. The earlier 649/705 unlinked comparison now gives
705/705 placed bytes, no masks. Every single-byte toggle, each destination
shift by eight and all 20 other matching location records fail equality.
The sibling 10,000 vectors, seven metadata paths and bounds panic passed
again. This is static layout evidence, not a link of the local synthetic
helpers into the original image. Panic strings, location object identity,
unwinding, compiler provenance and whole-component identity remain open.

## Controller candidate

One new first-party assets interval, suggested ID node115-assets-spot-3c0f840.
Use replay output work/i3908/spot-placed.bin at offset 0, length 705,
SHA-256 882c6c91d30c74e80dd266804349c9a55f297c5c57c973ce3c46f20fd9c44064.
The placed and target hex strings are in result.log. Preserve both this
placement rationale and the unlinked comparison. No gate requested.
Next isolate the preceding 462-byte caller's return and exclusion policy.
