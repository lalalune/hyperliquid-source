# RE-009 #11359 · Restart tracker guard destinations

Storage / ABCI. Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference base ad73ec171610d43450fcbaed2780234c0e43a741.
Static analysis and compilation only.

## Evidence

RE-009-i3910-a-tracker-owner left two guard comparisons at equal
length. Here the restart owners at ELF VAs 0x18802e0 and 0x4854da0
each pass RBP+0x2220 at +1283 and +3245 (decimal). Their callees
0x1894240 and 0x4868880 select the tree by tail jump +52 and ring by
call +61. Tracker is a layout analogy. No concrete field name inferred.

| Function | First VA | Peer VA | Raw bytes first / peer | Size each |
|---|---|---|---|---|
| tree | 0x2472a10 | 0x524db80 | 177 / 177 | 201 |
| tree guard | 0x24365b0 | 0x51c0c40 | 83 / 83 | 93 |
| wrapped segment guard | 0x24b36b0 | 0x57e1510 | 87 / 89 | 103 |

Each tree guard calls the same iterator twice and the same row
destructor once as its parent. The ring helpers 0x24fc440 and 0x585d3d0
route a first-segment row unwind from +112 to +207, then call the
wrapped guard at +256. A second-segment unwind goes from +144 to +169.
Both row calls inside each wrapped guard bind to its parent's ring row.
The tree rows 0x2431960 / 0x51ba980 differ from the ring rows
0x24afea0 / 0x57dd370. Substituting a common row address would fail.

## Implementation and comparison

row11359.rs uses a 272-byte ownership stand-in and a potentially
unwinding opaque call. The unit key and row contents are hypotheses.
Compare functions separately. Bind inspect per collection to the row
destination seen in that parent, so this is not a single link of the
object. Require all 26 PLT32/GOTPCREL operands to encode the supplied
destination minus four minus field VA, including repeated references.
No masks. The panic slot has RELATIVE addend 0x1680cab. The log records
all source and target bytes, raw differences, relocation symbols,
target FDEs and unwind records via tools/unwind_compare_115.py.
Its canonical CIE and CFA records strip address fields. The LSDA
records agree including landing sites. Personality remains symbolic
versus 0x5cad7b0 for the trees and wrapped guards.

## Reproduce

Repository root, rustc 1.95.0 (59807616e), Python 3.12.3,
Capstone 5.0.7, GNU readelf 2.42. No Cargo dependencies.

~~~sh
d=research/work-items/RE-009-node115-i11359-a/restart-tracker-guards
bash "$d/replay.sh" >work/guards11359.log
cmp work/guards11359.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

## Results and limitations

Two identical object builds. Six of six full functions match under
the stated bindings, zero raw equal, 794/794 individual byte low-bit
changes rejected. All six already have catalogue windows. No new
registration or gate. An initial library build using an i64 key and
264-byte row emitted 106/117-byte guards. The final binary crate
retains local direct calls. Its dying_next is still 957 versus 938
bytes, outside this comparison. No row implementation, allocator,
personality or checkpoint application claim. Next compare the two
payload dispatch tables reached by these distinct row paths.
