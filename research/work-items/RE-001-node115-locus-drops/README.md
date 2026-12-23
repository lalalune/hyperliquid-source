# RE-001 #3929 · Locus destruction at three distinct addresses

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis, ELF VAs with exclusive ends. Reference f07d96e782
plus the [vector comparison](../RE-001-node115-clearinghouse-vector/).
ABCI research allocation, rust-core dependency. No gate requested.

## Evidence

The [ABCI member list](../RE-001-node115-map-drop-owners/members.tsv)
includes the open entry at 0x32caf70. It calls 0x3031ba0 at 0x32cbddd
and 0x32d08d9, both with the stack address at +0x7230. Another
copy at 0x3d13b50 receives the staged value at 0x3c2f328 in the
[unwind path](../RE-009-i3923-abci-ownership-unwind-staging/).
The third at 0x3f44450 has a direct caller at 0x41145ad and a tail
jump from 0x3f28129. The incoming records in [census.json](census.json)
contain caller bounds and instruction prefixes. A .text scan for E8
and E9 requires a matching instruction decoded from a covering FDE.
The three starts have no relative pointer in the parsed table.
Indirect calls remain open.

All three visit the vector at +0x7c0 and use 0x3d93110 for the
1296-byte element on both paths. They drop the spot state at +0x80
and fee tracker at +0x7d8. The two indexed tables at +0x968 and
+0x9b0 release arrays of stride 96 and 232. The two owning maps
use strides 48 and 208. The set at +0xb78 precedes the second
indexed table in destruction order. The final map at +0xa38 has
32-byte rows. [check.py](check.py) compares all 16 offsets from
the compiled projection against the [capture order](../RE-009-node115-locus-context-root-captures/captures.tsv)
and rechecks each descriptor including size, alignment, destructor
and both methods in the ELF. The middle copy uses the descriptor
targets for scl, ftr, ust, uaR, blp, uac, vlt and msc. See the
[independent decoding order](../RE-008-locus-msc-fields-115/).

## Implementation and comparison

[field.rs](field.rs) models declaration order and ownership.
The two-case tags and nonzero word model Rust layout constraints.
They do not establish actual discriminants. The clearinghouse
element, spot state, fee tracker, pool and vault payloads use
size-preserving stand-ins with potentially unwinding destruction.
The first equal-length trial had its vector at +0xb80. Restoring
eight-byte alignment and adjusting which fields have unused
representations puts it at +0x7c0. Four CGUs give a 755-byte
negative control. Two 16-CGU builds with ThinLTO import limit 45,
checked overflow and the Wave 20 lock produce one [body](bodies.bin).

| FDE | Callers | Sites | Raw | Fixed | Fields |
|---|---:|---:|---:|---:|---:|
| 0x3031ba0..0x30320b3 | 5 | 12 | 1140/1299 | 1131/1131 | 42 |
| 0x3d13b50..0x3d14063 | 3 | 3 | 1137/1299 | 1131/1131 | 42 |
| 0x3f44450..0x3f44963 | 5 | 10 | 1135/1299 | 1131/1131 | 42 |

Three of 16 equal-length FDEs qualify outside four-byte PLT32,
GOTPCREL and PC32 RELAs with addend -4. Ordered bindings distinguish
all three. The two hashbrown panic Locations at 0x647a820 and
0x647a910 match the object by path suffix and coordinates 2489:9
and 169:43. Directory prefixes and full data identity are unresolved.
See [offline.log](offline.log) for 13 supporting matches and 19
direct helper extent mismatches. These include 86 versus 982 bytes
for the element, compared separately in the vector packet.
No additional credit for support functions. Frame comparison
allows symbolic personality versus 0x5cad7b0 and terminal CFA zeros.
A shortened range and a flipped opcode fail. Mutating each operand
individually preserves fixed equality and changes its destination.
Transitive helper, indirect, data, placement and final ELF checks remain open.

## Inventory and replay

Three disjoint dependency intervals, 3897 bytes, zero raw-equal,
three relocation-qualified. [inventory.log](inventory.log) counts
the two ABCI edges once, reducing external unregistered starts from
983 to 982 on the frozen graph. The first-party proposal remains
10040 starts with 9795 aligned and 245 outside. Next resolve the
3627-byte callers at 0x3007980, 0x3cf1010, 0x3d14c80 and 0x3f22170.

From the repository root on Linux x86-64, Bash, Rust 1.95.0, Python
3.12, Capstone 5.0.7 and pyelftools 0.33. Retain the work directory
from the vector and OutcomeTracker replays, including the locked
indexmap 2.7.1 dependency cache.

```bash
set -euo pipefail
p=research/work-items/RE-001-node115-locus-drops
for i in a b; do
    bash "$p/build.sh" "$w/leaf-$i" "$w/locus-$i"
    python3 -B "$p/check.py" "$w/locus-$i" | diff -u "$p/offline.log" -
done
python3 -B "$p/inventory.py" "$w/out/edges.jsonl" | diff -u "$p/inventory.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify reproduce catalogue-check
```

Initial generation appends --write to check.py and --register to
register.py before make catalogue. All three go to dep-rust-core-02.
