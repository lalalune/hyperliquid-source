# RE-007 #3916 • #115 rank row ownership during unwind

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `35e1f98ed210f6f29a098700b47c42a10d8479a0`. Static offline only.

This packet adds a verifier and raw log for the exception data behind the
registered [rank collection](../RE-007-node115-risk-rank-collect/README.md)
fold. Candidate for coordinator review is the 22-byte LSDA at
`0x2d373c..0x2d3752` (two more alignment bytes compared separately in the
count below). No new text membership or gate. Both the adjacent rank scan
and the 100-byte growth helper already appear in the catalogue. The seed
list is empty. The FDE index suggested the record at 0x1225444.

## Observed

The parent takes the address of rows::push_ranked as a build probe.
The rebuilt fold's GOTPCREL relocation at +0xe4 names the exact grow_one
definition in the post-ThinLTO rows object. The node call at 0x3913fa2
uses slot 0x64e8ca0, with RELATIVE addend 0x43bbe20. The latter passes
8 and 32 to 0x43bd550, consistent with the fold's shift by five. The
[layout-equivalent helper](../RE-002-node115-wave20-clone-growth-link/README.md)
does not identify a unique Rust type. The child definition is only 38 bytes
and calls grow_amortized. It fails the target's 100-byte extent. No claim
that push_ranked itself occurs in production.

The verifier follows the object section references and target PC-relative
FDE fields independently. The target CIE specifies zPLR with indirect
PC-relative personality. Its slot 0x64efa28 resolves to the
[registered Rust personality](../RE-002-node115-std-vtable-link/README.md)
at 0x5cad7b0. The fold starts at 0x3913ec0 and ends at 0x391403f.

| Comparison | Raw equal | Fields accounting for all differences |
|---|---:|---|
| Fold | 365/383 | five 4-byte call operands |
| FDE | 73/84 | CIE back distance, initial PC and LSDA reference |
| CIE | 28/32 | personality reference |
| LSDA including padding | 24/24 | none |

The CIE distance is a layout field, not an ELF relocation. The log includes
raw object hex and field bytes, ELF types (1 absolute 64, 2 PC32, 4 PLT32,
9 GOTPCREL), addends and targets. No code is patched. The LSDA has no
type table, and all three action fields are zero. Relative to the fold:

| Protected offsets, end exclusive | Calls | Landing offset |
|---|---|---|
| 0x83..0xb9 | get 0x4716be0 and rank 0x446b840 | 0x15d |
| 0xdd..0xe8 | rows growth | 0x149 |
| 0xe8..0x17f | deallocation and resume | none |

## Interpretation and limits

At lookup, rbx/rbp hold capacity and pointer from r14. Stack +0x10
contains user bytes. Before growth that stack storage instead holds the
vector header and rbx holds length. The growth pad reloads capacity and
pointer from stack +0x10/+0x18. The earlier pad uses the saved registers.
This explains why the cleanup states cannot be interchanged. Both save
the exception in r14, skip deallocation for zero capacity and otherwise
pass pointer, capacity times 32 and flags zero to
[sdallocx](../RE-002-node115-jemalloc-source-link/README.md) via 0x64df4a0.
Both resume through the verified _Unwind_Resume PLT entry. The four paths
are static CFG traversals. No evidence that any call actually unwinds in
a live node, no claim of original types or whole-program equivalence.

## Replay from root

Prerequisites are the pinned offline Cargo inputs, rustc +1.95.0,
Capstone and pyelftools. The verifier builds the unchanged parent with
its locked release profile and two jobs under work/n080/build. It never
runs either binary. Use a fresh build directory for a new toolchain.
Cargo symbol disambiguators can vary across checkouts.

```sh
make doctor
make verify
d=research/work-items/RE-007-node115-nested-risk-080-proof
python3 "$d/verify.py" >work/n080-replay.log
diff -u "$d/offline.log" work/n080-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The in-memory negative control swaps two well-formed landing offsets
in the captured LSDA and requires route rejection independently of the
digest and raw comparison. Baseline doctor passed. Initial verify timed
out during packet checks. Retry passed 16,181 manifests and 125,876
entries before packet addition. Only this packet was checked afterwards.
