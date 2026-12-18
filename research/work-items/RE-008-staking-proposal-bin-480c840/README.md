# RE-008 #3928 · Proposal byte sequence with inline quorum error

Staking. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, half-open extents. Base bdff2bb196. Static only.

## Question and evidence

Does the Proposal decoder reached from 0x4aa3b80 use the same weight
diagnostic as [Vote](../RE-008-staking-vote-bin-4802370/) even though
this reader lacks the weight call seen at [0x2fba770](../RE-008-staking-vote-map-bytes/)?

At 0x4aa4b4b the caller stores the start, end and zero in adjacent
words. Its E8 at 0x4aa4b72 calls [0x480c840, 0x480cfc4).
The seven calls to 0x47d2d20 use descriptor 0x64997c8 pointing to
`struct Proposal with 7 elements` at 0x90fcbe and Expected vtable
0x64978f8 with method 0x5c4f180. The length and destination columns
are observations. Field names come from the matched Rust reader.

| Missing length set at | Length | Field | Decode site and destination |
|---|---:|---|---|
| 0x480c877 | 0 | title | 0x480c8ca to 0x5891f90 |
| 0x480ca99 | 1 | description | 0x480c933 to 0x5891f90 |
| 0x480cb07 | 2 | end | 0x480c9ae to 0x4e36a50 |
| 0x480cd68 | 3 | votes | 0x480ca0a to 0x5899770 |
| 0x480cde3 | 4 | proposer | 0x480cbca to 0x537f800 |
| 0x480ce55 | 5 | quorum | inline, 0x480cc8b to 0x4892290 |
| 0x480cf2c | 6 | category | 0x480ccaa to 0x4e16b80 |

At 0x480cc3c the code takes 0x649b5b8. Slot +24 resolves to 0x4d9c940
and the 23-byte string at 0x7b9f69 is `tuple struct VoteWeight`.
This is the same table as the second field in Vote. The category reader
[0x4e16b80, 0x4e16c6d) instead uses 0x649b838, method 0x4d9c840 and
`enum ProposalCategory` at 0x7ba267. Both methods place completely.

The first build used the inherited short map expectation `a map`. It
matched the parent but failed to explain the method at 0x5941c70.
The final build uses `a map or a sequence of tuples` from 0x9385cf.
The comparator now also places four distinct rejection bodies (467 B)
and four 25-byte methods. String uses 0x64b4fd0 to 0x5942330,
Time uses 0x649d5a0 to 0x4e397b0, map uses 0x64b1850 to 0x5941c70
and User uses 0x64a4f80 to 0x53d6310. This distinguishes the three
114-byte specializations with equal instructions outside relocations.
The two title and description calls share one string body.
Weight and category use the invalid-type format at 0x44f07a, Unexpected via
0x64dfed0, Display at 0x57a6f70 and the custom error at 0x4892290.
This is the binary-input specialization. On actual copied u8 input
the first string visitor already rejects a byte. Later blocks describe
compiled alternatives, with no claim they are dynamically reached.

At 0x480ceaf and 0x480ceb3 the scale of eight then five gives 40 bytes
per vote row for sized release. Tree cleanup calls 0x5242a80 and the
unwind path calls 0x484f200. The parent CFI and 108 LSDA bytes at
0x352524 match. CIE 0x103d604 matches after resolving personality
slot 0x64efa28 to 0x5cad7b0. The category reader has equal CFI and no LSDA.

## Implementation and limits

Two fresh builds of the MIT [Proposal control](../RE-008-staking-vote-map-bytes/)
give a 1,791-byte visitor with an out-of-line weight decode. Explicit
inlining of the VoteWeight u8 rejection matches the parent but initially
left a 143-byte category helper versus 237. Adding the equivalent
ProposalCategory u8 case places both. The staged source SHA-256 is
`d0714afc4da7c63b3154c8392fc563ed11f720e685b13cb3d253d1dd6c4e397a`.
The inherited allocator declarations and locked chrono, serde and
rmp-serde dependencies are unchanged. The two staged builds use rustc
1.95.0, release, overflow checks, 16 codegen units, ThinLTO,
import-instr-evolution-factor 0.4, saved objects, no final link.

| Function | Raw equal | Unmasked equal | Placed | Same-size FDEs | Masked hits |
|---|---:|---:|---:|---:|---:|
| Proposal | 1736 | 1728 | 1924 | 3 | 1 |
| Category | 210 | 209 | 237 | 98 | 1 |

Only Proposal enters fp-staking. Category is an existing window.
bodies.bin is the compiler section before placement. census.json records
all 49 and 7 four-byte PC32, PLT32 or GOTPCREL fields with addend -4.
Placement uses S+A-P and the slot VA for GOT references. Shifted starts,
truncation, swapped time and proposer calls, removal of individual masks
and a bit flip at every byte test the comparison. For masked positions
only the placed comparison rejects the bit flip.

Nine of ten distinct direct or address-taken compiler helper bodies
excluding the unwind PLT match outside their own relocation fields.
The 849-byte tree destructor differs at 14 unmasked positions.
At +67 and +500 the build sets EAX to zero then copies RBX to RDI.
The target reverses those instructions. Both bodies are retained.
No helper credit. The panic source filename differs, with the same
serde_core value.rs line 1096 column 17. Remaining gaps include full
helper placements, dynamic imports, category variant names, ordinary
sequence and map behavior, and linked layout. No gate change. Next
check the destructor scheduling under the parent crate's target CPU.

## Replay

At repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33
and Capstone 5.0.7. Only fresh ignored build directories are written.
The optional --write on compare.py regenerates census.json and bodies.bin.

~~~sh
p=research/work-items/RE-008-staking-proposal-bin-480c840
objdump -d -Mintel --start-address=0x4aa3b80 --stop-address=0x4aa6d5e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x480c840 --stop-address=0x480cfc4 artifacts/node/115/hl-node
out=$(mktemp -d work/proposal-bin-XXXXXXXX)
bash "$p/build.sh" "$out/a"
bash "$p/build.sh" "$out/b"
python3 -B "$p/compare.py" "$out/a" "$out/b" >"$out/offline.log"
cmp "$p/offline.log" "$out/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
