# RE-001 #3929 · BridgeEpoch across the L1 shared tracker readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 0fb3774405 and the [extended seven-component walk](../RE-001-node115-evm-broadcaster/inventory.tsv).
Components bridge and l1-shared. All addresses are original ELF VAs.

## Question and evidence

The extended walk found two additional BridgeEpoch string references
through registered rmp-serde helpers. Can we tie them to particular
Bridge2 fields even though both payload layouts yield the same instructions?

[trace.py](trace.py) follows two PLT32 relocations of the independently
compiled Bridge2 reader at 0x4c1a1e0. Each identified target field points
to a full FDE. Following the corresponding **source** symbols separates
the paths. [records.json](records.json) gives exact call PCs, E8 bytes,
relocations, complete extents, hashes and the two unequal body pairs.

| Bridge2 field in the probe | Call PC | Tracker | Rows dispatcher | Map visitor, end exclusive | Value reader |
| --- | --- | --- | --- | --- | --- |
| validator_set_signatures | 0x4c1b04d | 0x47aace0 | 0x48ea680 | 0x598de10..0x598e146 | 0x49eca20 |
| validator_set_finalized_votes | 0x4c1b681 | 0x47b06b0 | 0x4935830 | 0x598f6c0..0x598f9f6 | 0x4b903c0 |

Each tracker calls its dispatcher twice, at displacement fields +841
and +4814. The dispatcher calls its visitor at field +310. Both visitors
supply the 11-byte BridgeEpoch name at 0x924d16 to 0x47a1da0 and call
their value reader at field +244. The failure path supplies “duplicate
key” at 0x9385ec. The target key name contradicts the bare u64 key in
the existing probe. [build.sh](build.sh) changes just those two key
parameters in an isolated copy of the RE-008 state harness and selects
Bridge2 as its root.

## Compiled comparisons

Two builds agree. These eight supporting bodies already have registrations.
Only four-byte compiler relocation fields listed in records.json are
masked. Corresponding calls must resolve to the listed starts. Operand
checks use RE-008 census.py. First-byte flips, plus-one field shifts and
string shifts fail.

| VA | Raw equal | Unmasked equal |
| --- | ---: | ---: |
| 0x4c1a1e0 | 18605/19727 | 18555/18555 |
| 0x47aace0 | 7009/7387 | 6971/6971 |
| 0x47b06b0 | 7008/7387 | 6971/6971 |
| 0x48ea680 and 0x4935830 each | 1921/2073 | 1917/1917 |
| 0x47a1da0 | 694/718 | 694/694 |
| 0x49eca20 | 4591/4851 | 4579/4579 |
| 0x4b903c0 | 4593/4851 | 4579/4579 |

**Both map visitors remain unmatched.** Each compiled body is 826 bytes
against 822. At +414 the object stores immediate zero to [rsp+8] with
48c744240800000000. The target stores r12 with 4c89642408. On this
empty-map branch, ebx was zero and r12d was set to min(ebx, 0x5555).
Comparing instruction forms while ignoring branch, call and RIP-relative
operands isolates that store. This diagnostic earns no byte credit.
The string field for the duplicate-key message moves from +698 to +694.
No padding, truncation or instruction substitution is applied.

These observations support Bridge2 use of two shared tracker specializations.
The [foundation inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)
assigns both visitors to foundation from “duplicate key”. The compiled
L1Map path corroborates that inference. Count neither as a new bridge
or L1 shared implementation. The shared wrapper names, field type identities and exclusive
ownership remain uncertain. The tracker and dispatcher bodies also compare
against the other branch's layout. Only the root call positions distinguish
the paths in this probe. Keep the two outside rows open. No added registry
entries, denominator increase or gate request.

## Reproduce

From repository root on Linux x86-64, rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33, binutils 2.42. The harness uses its
existing offline lock, ThinLTO with import limit 70 and saved pre-link
objects. The captured binary is only read. Use fresh build directories.

~~~sh
p=research/work-items/RE-001-node115-bridge-epoch-rows
for name in full fullb; do bash "$p/build.sh" "$name" 70; done
python3 -B "$p/trace.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Use --write to regenerate records. Next investigate the zero-capacity
allocation path in the two L1Map builds. Cross-wrapper symbol identities,
remaining data and helper bindings, unwind placement, indirect callers
and execution behavior are open.
