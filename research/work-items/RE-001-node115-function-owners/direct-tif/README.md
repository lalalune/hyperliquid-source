# RE-001 #11362 · Direct-buffer time in force and the three Fam46 copies

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base bceaec18182422e3719a84c93b0bc2237d924012. Scope is this folder.

## Evidence

Propose one new foundation / vendored-crates registration for rmp-serde
1.3.0 at ELF VA 0x260eef0..0x260ef7a, FDE 0xd2ecb8. The owner table
had no attribution. The only E8/E9 reference in .text is the decoded
0x25de2ff call from 0x25ddf30. R8 points to +165, RDX to tif and ECX
is three. Writer +27 selects the key write. Discriminant five appends
nil, reserving and reloading length when full. The other valid tags
tail-jump at 0x260ef51 to 0x25da5c0. The enum interpretation is inferred
from compiled Tif, the call, and the five dispatch entries for Alo, Ioc,
Gtc, FrontendMarket and LiquidationMarket.

Refine the existing orderbook Fam46 labels to Tif. Count none twice.
The same Rust symbol matches three complete functions after placement.
The latter two are alternatives excluded by the actual tail displacement.

| ELF VA | Raw / placed out of 863 | Table | LiquidationMarket | Reserve |
|---|---|---|---|---|
| 0x25da5c0 | 815 / 863 | 0x5f0024 | 0x5f1475 | 0x231e050 |
| 0x4497590 | 815 / 863 | 0x7cf604 | 0x7d0c5c | 0x43bd910 |
| 0x5192420 | 825 / 863 | 0x91d250 | 0x91e508 | 0x5963a10 |

## Reproduce

From repository root on Linux x86-64 with Rust/Cargo 1.95.0, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33, offline cached sources.
No captured code or compiled probe execution.

```sh
set -eu
p=research/work-items/RE-001-node115-function-owners/direct-tif
for out in work/dt3xa work/dt3xb; do
    bash "$p/build.sh" "$out"
    python3 "$p/replay.py" "$out" > "$out/result"
    cmp "$out/result" "$p/offline.log"
done
```

## Implementation and comparison

Reuses dynamic-tif's MIT field probe, allocator and locked dependencies
with Vec<u8>. A single unit with separate text and enum uses but forced
argument promotion and no function pointer gave 136 bytes and a by-value
tag. Keeping an addressable serializer and using default optimization
passes preserves the reference. The exported contexts model codegen only.
Both builds give the same log. The first was rebuilt after correcting
the lifetime on the probe's static function pointer.

The adapter has 126/138 raw, 138/138 placed with PLT32 +30 write_str,
+98 Tif and +125 reserve. Each enum uses PC32 +13/+133 and ten PLT32
calls. Code fields use destination minus field VA minus four. The five
PC32 entries per table use symbol VA plus addend minus entry VA.
No other masks. All 2727 individual low-bit flips in code and 60 in
tables fail. .text file offsets are VA minus 4096. The log includes
object bytes, disassembly, FDE hashes, placements and table bytes.

Local write_str and reserve are 643 and 127 bytes versus 650 and 142
at the direct field destinations. No transitive helper, vtable, CFI,
whole-ELF or acceptance gate claim. Next compare the direct amount writer
at 0x260e470, including the release on its normal and unwind paths.
