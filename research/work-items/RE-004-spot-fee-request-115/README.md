# RE-004 #3908 · Constructing the spot fee request at 0x3c11de0

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 105f691f6e. The question is how pair metadata, token class
and the optional outcome multiplier reach the
[spot quote](../RE-004-fees-spot-quote/). One compiled assets window.
No additional helper, twin or gate credit.

## Observations

.text VA [0x3c11de0,0x3c12005), file [0x3c10de0,0x3c11005),
FDE 0xe5100c. The two sizing calls at 0x23f1a0c and 0x23f1af2, the call
at 0x3c0d1e3 and both at 0x3c0e5e4 and 0x3c0e721 were decoded from
their enclosing FDE starts. These sites link to the
[fee trace](../RE-010-node115-exchange-spot-fees/) and
[maker lane](../RE-004-node115-volume-maker-lane-115/).
No exhaustive caller count is claimed.

At 0x3c11e2d the classifier takes the state at RSI+0x10 and the index
from input+8. It reads the first word of a 32-byte pair and returns 1
on membership. At 0x4556ddf the deque probe shifts by four, so keys
are 16 bytes apart. This refines the [earlier classifier
model](../RE-004-i3908-spot-meta-and-px-diff/) with an 8-byte deque
element. On a miss it calls slot 0x64e4ec8 resolving to 0x3c07600 and
returns 2 for any nonzero byte, otherwise 0.

The main body repeats the pair lookup and follows two independent
IndexMaps at state+0x58 and +0xe8. The first has 24-byte entries,
key +8, value +16. The second has 160-byte entries, key +0x98 and
factor +0x70. Empty and singleton fast paths precede hashing. A miss
clears the option tag. A hit forwards the double without arithmetic.

At 0x3c11fcb RDI is the original output, RSI is input+0x18's pointer,
and RDX addresses the assembled request. Its fields follow from the
stores at 0x3c11f6f through 0x3c11fb7.

| Request offset | Source |
| --- | --- |
| +0, +8 | tag and optional factor |
| +0x10 | state+0x1c8 scale |
| +0x18, +0x19 | input+0x36 and class |
| +0x20, +0x28 | input+0x10 amount and input+0 builder |
| +0x30 | 20 bytes from input+0x20 |
| +0x44, +0x45 | input+0x35 and input+0x34 |

## Implementation and comparison

`spot.rs` uses Rust field ordering for a nested rates record. The
request offsets are tested with this toolchain. Names, bool value type,
opaque builder and tracker references and output storage are models.
The quote edge is a local forwarding boundary to an external Rust
declaration. Only the call operand is placed at the target quote FDE.
Its six-byte adapter is excluded. The fallback declaration similarly
bounds the classifier. Tests supply observers for those edges.
The additional IndexMap uses keep generic helpers out of line.

| ELF VA | Raw equal | Four-byte references | After placement |
| --- | ---: | ---: | ---: |
| 0x3c11de0 request | 516 | 10 | 549/549 |
| 0x3d4e450 class | 249 | 4 | 264/264 |
| 0x4556d70 ring | 289 | 0 | 289/289 |
| 0x47172c0 hash | 367 | 1 | 371/371 |
| 0x45927a0 hasher | 471 | 0 | 471/471 |
| 0x3ed2180 token probe | 212 | 8 | 244/244 |
| 0x3ed2280 outcome probe | 212 | 8 | 244/244 |

All 509 main nonrelocation bytes agree. The two hash symbols alias
one object section. The main match is unique among 56 equal-size text
FDEs. Calls bind ambiguous helpers. census.json retains both byte streams,
all relocation offsets, symbols, addends and destinations, including the
two main panic Locations at 0x6476678 and 0x6493b30. Only compiler
PLT32, PC32 and GOTPCREL fields are placed. CIEs agree, and FDE
instructions agree after header placement with four extra object
DW_CFA_nop bytes for main and ring. No LSDA on these seven bodies.
No vtable reference observed. Target Location paths and coordinates
are checked, while linked source path equality, panic implementations,
fallback, full quote, callers and whole-component identity remain open.

## Reproduce

From the checkout root on Linux x86-64 use the locked dependencies of
src/node115-risk-spot-hold-reserve, rustc 1.95.0, Capstone and pyelftools.

```sh
p=research/work-items/RE-004-spot-fee-request-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c11de0 --stop-address=0x3c12005 artifacts/node/115/hl-node
```

The replay logs versions, hashes and flags in the script and offline.log.
Only new Rust tests execute. Two object builds must agree. The five
focused tests cover offsets, empty and singleton maps, larger maps,
class precedence in both forms, NaN payload, missing keys, zero,
maximum amount and bounds panic. Three shared L1Map tests run too.
The verifier rejects 2,432 one-byte flips and 31 destination shifts.
Initial generation used `bash "$p/replay.sh" --generate`. Registration
uses `python3 -B "$p/census.py"` and `make catalogue`.
Next resolve the remaining quote extent difference at 0x3c16680.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x3c11de0; the harness had that code in `spot.rs`.
It is now `Meta::spot (called from Meta::factor)` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
bodies.bin is byte-identical. census.json was regenerated with replay.sh --generate: one anonymous rodata symbol index changed (the Location constant). The new offline.log is stdout only (no cargo status line).
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
