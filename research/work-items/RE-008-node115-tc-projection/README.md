# RE-008 #3926 · How is the concise timeout certificate built?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f92be44fba. Static ELF virtual addresses, exclusive ends.
One new first-party window. No milestone or denominator change.

## Evidence

[The checker](census.py) decodes complete FDEs before checking the
following instructions. [Raw observations](offline.log) include the
instruction bytes, slot contents, destination names and comparisons.

* Both 0x57e826c and 0x57e833b call slot 0x64eb2e8. Its symbol-free
  RELATIVE addend is 0x4e2a3c0. The two containing functions receive
  calls from 0x4eca041 and 0x4eca145 in the
  [concise message path](../RE-008-node115-concise-cleanup/README.md).
* For the outgoing case let H be 2^63. At 0x57e82f7 a negative input
  word translates to the word plus H+1 modulo 2^64. Nonnegative words
  select entry zero. Entry 4 of the table at 0x935a28 selects 0x57e8330.
  The constructor passes input+8 and output+8 to the projection. It
  then adds two to H+1 and stores H+3 at output+0 via 0x57e8550.
* The caller passes its temporary to 0x4ec9510 at 0x4eca150. H+3
  selects entry 4 of table 0x9180f8, giving 0x4ec957c. This adds
  eight to the data pointer and supplies the strings `OutMsgConcise`
  and `Tc`, variant index 4, to 0x5104f60. The call at 0x5105024
  reaches 0x4ec87d0. Its four field writers establish the output
  meanings below. These names describe native fields, without a
  claim about a network encoding.

| Input offset in projection | Output offset | Field | Writer |
|---|---|---|---|
| +136 | +32 | round | 0x5113050 |
| +48 | +40 | high_qc_round | 0x5113050 |
| +32 through +47 | +48 | hardfork | 0x51117b0 |
| +104 | +0 | validator_to_attested_round | 0x51123f0 |

The input map selects a tree on exactly H. The ring branch splits
at the allocation boundary and scales by 104. Both branches build
a 72-byte iterator at rsp+8. The call at 0x4e2a4ac projects to a
vector at rsp+96. The call at 0x4e2a4b7 builds the output map.
The [shared collector analysis](../RE-008-i3926-consensus-ownership-qc-summary-owner/README.md)
establishes the 20-byte key and leading value word. The
[map field](../RE-008-node115-validator-map-fields/README.md)
independently observes the resulting 32-byte rows.

## Implementation and comparison

[project.rs](project.rs) uses partial native views. The opaque storage
and pair of words for hardfork are layout inferences. [model.py](model.py)
combines the MIT [batch 14 iterator](../RE-008-node115-consensus-identity-batch-14/source/consensus_types.rs)
with [batch 25 construction](../RE-008-node115-consensus-identity-batch-25/source/node.rs)
inside its map module. This preserves the private builder, stable sort,
last equal key and tree threshold above 64. A separate module produced
a 292-byte builder. The two retained builds agree on both functions
and the collector. The original target compiler settings are unknown.

| Full FDE and STT_FUNC | Raw equal bytes | Outside RELA | Placed |
|---|---:|---:|---:|
| 0x4e2a3c0..0x4e2a4dc | 277/284 | 276/276 | 284/284 |
| 0x4dbffc0..0x4dc00e1 | 265/289 | 261/261 | 289/289 |

Zero raw-equal bodies. Two relocation-qualified. Only the first is
new. The second already has the exact-copies entry for 0x4dc0200.
[bodies.bin](bodies.bin) contains the unchanged sections in table
order. [census.json](census.json) records hashes, FDEs and operands.
Only four-byte PLT32 and GOTPCREL fields with addend -4 are masked.
Placement recomputes destination minus four minus field VA, including
both direct calls and the builder's seven edges. The verifier checks
the sort and free slots and resume import. No vtable dispatch occurs
inside these two bodies. CIE and CFI agree excluding the personality
displacement, frame links, relocated addresses and trailing CFI padding.
The projection has no LSDA. The builder's 28 LSDA bytes agree.

Every single-byte low-bit mutation, extension and truncation fails.
Swapping the rounds leaves 9 differing unmasked bytes. Using 96-byte
rows produces 296 bytes. The checker compares full extents only.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools,
Capstone and rustc 1.95.0. [build.sh](build.sh) uses ThinLTO, O3,
checked overflow, PIE, 16 downstream units and three LLVM threads.
It emits objects under ignored work/ and runs no compiled code.

```sh
d=research/work-items/RE-008-node115-tc-projection
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/tc-projection.log
cmp "$d/offline.log" work/tc-projection.log
objdump -d -Mintel --start-address=0x4e2a3c0 --stop-address=0x4e2a4dc artifacts/node/115/hl-node
```

The collector 0x5ba6950 is still 1,270 bytes against 1,271 and has
different register allocation. Its target reloads the iterator tag as
a full word before allocation. The model compares a dword and reloads
later. No collector credit. Nested builder helpers, complete callers,
original types, integrated ELF identity and runtime behavior remain
open. Next compare the tag loads across iterator inlining boundaries.
