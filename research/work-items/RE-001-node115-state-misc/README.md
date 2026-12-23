# RE-001 #3929 · The state field dropped at +0x3908 and +0x1de8

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only, ELF VAs, exclusive ends. Reference 994067d175 plus
[the large owner](../RE-001-node115-large-state-owner/). ABCI
research allocation, rust-core dependency. No gate requested.

## Evidence

[check.py](check.py) follows two calls from each of four 3627-byte
owners. Each call is preceded by LEA from RBP. The large layout
passes +0x3908. The smaller three pass +0x1de8. Both paths in
0x3cf1010 and 0x3d14c80 converge on 0x3d0daa0. The latter's
cleanup calls at +0x16f and +0x18c reach 0x3d11e80 and 0x3cf46b0,
also the drop pointers at 0x6478c78 and 0x6478cf0. These identify
two fields in [the projection](../RE-001-node115-bound-fields/layout.json)
of visitor 0x3d25f00. Its two descriptors 0x644b9b0 and 0x64a8840
give size 248, alignment 8 and different 614-byte drops.
Neither of these drops is claimed here.

The [prior outer layout](../RE-002-node115-perpdex-owner-drop/)
reserves 440 bytes before the next dropped field. An initial
440-byte substitute also matched the fixed instructions. Destruction
alone cannot establish the trailing extent. The 248-byte field
interpretation uses all 12 compiled offsets and all descriptor headers.
The remaining 192 bytes are outside this interpretation.

## Implementation and comparison

[field.rs](field.rs) uses two ring or tree maps. The key and value
headers in 0x3c601f0 give 20 and 16 bytes with alignment 1 and 8.
In 0x3c52c00 the values are 36 bytes aligned to 4. The observed
ring strides are 40 and 56. Three 16-byte-stride vectors and an
ordered set account for the other drops. The enum tags model layout
constraints. Names, primitive types and semantics remain inferred.

| Start | End | Selected owners | Raw | Fixed |
|---|---|---|---:|---:|
| 0x302a250 | 0x302a3ef | 0x3007980 | 369/415 | 363/363 |
| 0x3d0daa0 | 0x3d0dc3f | 0x3cf1010, 0x3d14c80 | 365/415 | 363/363 |
| 0x3f3cf40 | 0x3f3d0df | 0x3f22170 | 365/415 | 363/363 |

Two Rust 1.95.0 ThinLTO builds, 16 CGUs, import limit 45, checked
overflow, one [object body](bodies.bin). Three of 61 equal-length
FDEs qualify. The two landing-pad calls distinguish each binding
sequence. Only the 13 PLT32 or GOTPCREL operands of width four and
addend -4 are masked. [census.json](census.json) preserves instruction
bytes, bindings, hashes and frame comparisons with terminal CFA
padding and symbolic personality versus 0x5cad7b0. A changed opcode
and shortened range fail. Flipping one bit in each field survives
masking but changes the decoded destination. Seven supporting
helpers qualify, with no new credit. [offline.log](offline.log)
records the three unequal-size tree helpers. Other callers, helper
closure, indirect edges and linked data identity remain open.

## Inventory and replay

Three disjoint dependency starts, zero raw-equal, three relocation-
qualified. [inventory.log](inventory.log) records no direct hit
from the 10040 retained members, 9795 aligned and 245 outside.
The 981 external unregistered destinations remain. Next compare
the field at +0x40c0 in the large layout, dropped by 0x3d0dc40.

Run from repository root with Bash on Linux x86-64, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. Retain leaf-a, leaf-b and
out/edges.jsonl from the preceding vector replay.

```bash
set -euo pipefail
p=research/work-items/RE-001-node115-state-misc
for i in a b; do
    bash "$p/build.sh" "$w/leaf-$i" "$w/misc-$i"
    python3 -B "$p/check.py" "$w/misc-$i" | diff -u "$p/offline.log" -
done
python3 -B "$p/inventory.py" "$w/out/edges.jsonl" | diff -u "$p/inventory.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify reproduce catalogue-check
```

Initial export appends --write to check.py and --register to
register.py before make catalogue. All three go to dep-rust-core-02.

Main registered 0x302a250 first (RE-002-node115-harness-rematch-features). Its comparison stays here without a window.
Main registered 0x3d0daa0 first (RE-002-node115-harness-rematch-features). Its comparison stays here without a window.
Main registered 0x3f3cf40 first (RE-002-node115-harness-rematch-features). Its comparison stays here without a window.
