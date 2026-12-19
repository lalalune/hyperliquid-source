# RE-009 #3923 · Where do the two maps under 0x2456840 send their visits?

ABCI, Linux x86-64 node #115, ELF VAs. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d99a5fc8e4. Static non-UI comparison.

## Observations

The [eight-field parent](../RE-002-node115-elf-root-visitors/README.md)
at 0x2456840 uses receiver +168 for its first field. The instruction
at 0x2456856 references descriptor 0x6430200 with size 64, alignment 8,
drop 0x242d670, visitor 0x2330440 and constructor 0x23303f0. The
visitor jumps directly to 0x2392310. Both addresses were unregistered at the reference commit.

The constructor starts a list of two slots. The first holds another list
with a single slot. Each pass obtains that same slot for a map. The
constructor at 0x2d4fbc0 supplies three children on first use. The calls
to 0x2d552d0 at 0x23923ef and 0x239248b use receiver offsets 0 and 32.
They agree with the two sites in the
[direct map census](../RE-009-i3923-abci-root-maps-wave2-115/README.md).
The outer second slot receives the count 2 via 0x64df560 and 0x64df538
only after both passes succeed.

## Compiled evidence

[maps.rs](maps.rs) uses a transparent wrapper over two 32-byte row
containers. The one-child method visits each container in turn. The
two-element array uses a list of trait references followed by its length.
Building references explicitly in the initial probe gave 382 bytes.
Using each_ref and inlining empty-slot construction gave 475.

| Entry and FDE | Raw equal | Equal outside RELA | Placed | Matches / peers |
|---|---:|---:|---:|---:|
| 0x2392310 / 0xd045b0 | 443 | 439/439 | 475 | 2/47 |
| 0x2330440 / 0xd00c08 | 2 | 1/1 | 5 | 321/543 |
| 0x2d4fbc0 / 0xd94534 | 73 | 73/73 | 81 | 85/227 |
| 0x23303f0 / 0xd00bec | 69 | 69/69 | 77 | 160/244 |

The five-byte jump is identified by
the incoming descriptor slot and the exact destination. The other
475-byte match 0x5869e80 calls 0x4d9db00 and 0x4d9e340. The [upper pair](../RE-009-abci-side-visitor/README.md) landed in 6b8f4719f2
while this comparison was in progress. Both unplaced objects yield the
same 480 bytes after ordering the functions. The lower pair has its own
validated edges and descriptor, but receives no additional window credit.
The constructors also have prior windows. The prior map body is checked separately against all 967 target
bytes and its 16 recorded edges. It has 903 raw equal bytes.

[check_maps.py](check_maps.py) removes the inlining restriction on a
temporary copy of the MIT group source and builds twice. The verifier
checks every four-byte PLT32 or GOTPCREL field with addend -4,
including both allocation paths. Repeated references use the same
object symbols. The caller, descriptor, target and compiled unwind
records and raw differences are in [census.json](census.json). CIE,
CFA programs and LSDA agree. [bodies.bin](bodies.bin) contains the
unplaced functions in table order.

Changing the count to one produces a 487-byte body. The checker also
rejects changed opcodes, displacement targets and short frames. Rust
tests check the same child list address for both inputs, wrong counts,
early exit on either pass, the length visit and reuse.

## Inferences and limits

Rows is a size and alignment model. The row visitor is an opaque call
in this build. Its prior comparison is replayed from the original
object bytes. Field names, map contents, destructor, allocator and
length leaf implementations remain outside this comparison. No gate
change or whole-ELF claim. Next join the map's B-tree step to both
source representations.

## Reproduce

Run from the repository root. [offline.log](offline.log) records the
versions and options. Only independently built tests execute.

```sh
d=research/work-items/RE-009-node115-abci-two-maps
mkdir -p work
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x23303f0 --stop-address=0x2330445 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2392310 --stop-address=0x23924eb artifacts/node/115/hl-node
bash "$d/run.sh" > work/two-maps.log
diff -u "$d/offline.log" work/two-maps.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial generation used run.sh --write.
Replay permits consistent changes to compiler-generated symbol hashes.
