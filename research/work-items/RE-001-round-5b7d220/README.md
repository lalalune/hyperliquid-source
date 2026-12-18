# RE-001 #3914 · First projection from 0x5373ab0

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
L1-shared, rust-alloc dependency. Source baseline 73c2ce47b6 and this
independent MIT Rust probe. Does the first iterator supply a vector of
32-byte keys before the identifier quorum check builds its set?

## Observations

The [identifier check](../RE-010-node115-part-l1-shared-04-proof/)
FDE [0x5373ab0,0x5373e34) calls [0x5b7d220,0x5b7d530) at 0x5373b8b.
Its result feeds the first set builder. The calls at 0x5373c2b,
0x5373c88 and 0x5373d72 reach 0x4d079a0, 0x36c7f70 and the
[second projection](../RE-001-round-5348cf0/) at 0x5348cf0.

At 0x5b7d237 tag 2 selects a pair of ranges. The short path advances
by 32 and switches spans on exhaustion. The other path calls 0x513ba50
at 0x5b7d27f and 0x5b7d413. Empty input writes (0,1,0) at 0x5b7d4cd.
For nonempty input the initial allocation has a four-item floor.
The count is scaled by 32 with overflow and sign checks. The growth
path passes alignment 1 and size 32 to 0x5963a10. Cleanup releases
the buffer through 0x64df4a0 and resumes unwinding at 0x63f0a50.

## Inference and comparison

The candidate projects cloned keys from L1Map<Digest, ()> into Vec.
Digest models a 32-byte array. Its name and nominal type remain open.
The temporary map isolates the BTreeMap iterator step in one function.
The generated 226-byte project wrapper exposes SpecFromIterNested at
a direct call. Only the collector and its three direct or transitive
local callees below are compared.

| Target | Linked | Length | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|---:|
| 0x5b7d220 | 0x37710 | 784 | 758 | 752/752 | 8 |
| 0x513ba50 | 0x37c10 | 545 | 529 | 529/529 | 4 |
| 0x5963a10 | 0x37680 | 142 | 134 | 130/130 | 3 |
| 0x5963650 | 0x37590 | 233 | 221 | 217/217 | 4 |

Both eight-unit ThinLTO links reproduce the four complete FDEs after
checking 19 four-byte PC32, PLT32 and GOTPCREL operands. census.json
preserves the raw linked bodies, target hashes, symbol and instruction
destinations, section addends, relative slots and both panic Locations.
Frame programs agree after address resolution and trailing zero padding.
The collector and iterator have identical corresponding LSDA call-site
tables of 18 and 11 bytes. The other two have no LSDA. The two-unit
control produces an 800-byte collector. Each link rejects 1,739 byte,
destination and boundary mutations plus every single field omission.

## Replay

From the repository root on Linux x86-64 with the locked dependencies
cached, rustc 1.95.0, Python 3.12, pyelftools 0.33, Capstone 5.0.7 and
GNU binutils 2.42 run

```sh
D=research/work-items/RE-001-round-5b7d220
(cd "$D" && sha256sum -c MANIFEST.sha256)
alloc=$(bash research/work-items/RE-001-agent-expiry-3be8660/build.sh)
tmp=$(bash "$D/build.sh" "$alloc")
python3 -B "$D/census.py" "$tmp" >"$tmp/replay"
cmp "$tmp/replay" "$D/offline.log"
objdump -d -Mintel --start-address=0x5b7d220 --stop-address=0x5b7d530 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5373ab0 --stop-address=0x5373e34 artifacts/node/115/hl-node
readelf -Wr "$tmp/first/probe"
```

Regeneration uses --write on the census invocation, followed by
`python3 -B "$D/register.py"` and `make catalogue`. No ELF is executed.

## Remaining gaps

The three helpers already have separate dependency placements. Register
only 0x5b7d220. Allocator, panic and unwind endpoints are checked as
edges. Their full transitive bodies, data and vtables remain outside this
comparison. The 900-byte caller still differs in instruction scheduling
and register choice. The original crate graph, whole-link identity and
the component identity gate remain open.
