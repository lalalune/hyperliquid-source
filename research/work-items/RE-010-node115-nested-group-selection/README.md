# RE-010 #3924 · Group selection in the two outer action layouts

Component action-dispatch, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 81fb3c0d69. Static ELF virtual addresses. Ends in [offline.log](offline.log)
are exclusive. No captured program ran.

## Evidence

Do both outer group checks use the same limits and asset extraction as the
[central check](../RE-010-node115-dispatch-low-group-router/README.md)?
The two switches put the cancellation guards in their own code. The central
check calls collectors that perform these guards internally.

| Role | Timed | Recording | Bytes per FDE |
| --- | --- | --- | ---: |
| Router | 0x4d90ba0 | 0x4d90d40 | 407 |
| Single asset | 0x50d6980 | 0x50d6ab0 | 295 |
| Order | 0x50d73a0 | 0x50d79d0 | 363 |
| Batch modify | 0x50d6d60 | 0x50d6be0 | 379 |
| Cancel | 0x50d7860 | 0x50d6ee0 | 363 |
| Cancel by client ID | 0x50d76e0 | 0x50d7050 | 379 |
| Net child vault positions | 0x50d71d0 | 0x50d7510 | 460 |

The callers at 0x5921e20 and 0x5921480 issue E8 calls at +0x403 and
+0x5e5. Both selectors subtract 0x86, substitute 20 on borrow and use
a signed 92-entry table (0x914eb8 and 0x915028). Arm 52 reloads the
pointer at +32 and repeats. Each compiled table's 92 PC32 relocations
resolve to exactly the block offsets in the corresponding #115 table.

At +0xab, +0xcd, +0xf3 and +0x133, the router compares the count with
10,001 for arms 4, 2, 13 and 3 respectively. Above 10,000, all four
reach +0x13d and store 0x158 and the collection header pointer. Arm 3
branches below the threshold to +0x187. The order, batch, cancel and
client ID loops load a u32 at +32, +56, +8 and +16 from rows of 56,
80, 16 and 20 bytes. The ordered-set loop calls 0x513b420 to advance.
The classifier gets context +0x90 in both copies and +0x7c0 or +0x1330
respectively. On tag 0x1a2, kind 1 yields error 0x174. The other path
inserts the quotient by 10,000 into a tree. Role names and the BTreeSet
model follow the [central collectors](../RE-010-node115-dispatch-low-asset-scopes/README.md).

## Implementation and comparison

[nested.patch](nested.patch) adapts the MIT central probe for an offline
object build. It omits the global allocator, moves the cancellation guards,
constructs iterators after the empty tree and keeps the ordered iterator
step out of line. The inlined fallible cancel guard retains the unsigned
below branch. A direct length comparison instead gave an equivalent
compare with 10,000 and a below-or-equal branch, two unequal bytes.
With default loop rotation the four vector collectors were 361 bytes each.
Disabling header duplication with rotation-max-header-size=0 reproduces
the top-tested loops. These are build choices. Original flags are unknown.

[census.json](census.json) records the input hashes, target bytes, per-field
bindings, table offsets, helper FDE hashes and per-body comparisons against
the untouched rustc sections in [bodies.bin](bodies.bin). Two builds agree.
14 distinct FDEs, zero raw-identical, 14 relocation-qualified, 4,960/5,292
raw and 4,900/4,900 equal outside 98 four-byte PC32, PLT32 and GOTPCREL
fields with addend -4. Each displacement is checked against its role.
The GOT bindings are 0x64e5b38 → 0x46aac00 and 0x64df4c0 → 0x1680cab.
Tree insert and drop reach 0x51d20f0 and 0x5242f10. The unwind PLT at
0x63f0a50 reaches the _Unwind_Resume JUMP_SLOT at 0x64ee178.
Vault distribute and transfer share 0x532fb80. No callee counted twice.

The verifier rejects 36 instruction operand or branch changes, 98 redirected
fields and 184 altered table entries. Six Rust tests per layout cover the
two cancellation row formats at 0, 1, 10,000 and 10,001, batch and net
limits, errors, deduplication, nested actions and map semantics.

## Unwind evidence

[frames.py](frames.py) compares each of these 14 functions and the two
[reference admissions](../RE-010-node115-reference-admission-pair/README.md)
using tools/unwind_compare_115.py. [frames.json](frames.json) includes
the decoded target and object records. All 16 functions have matching
ranges, call frame programs (including padding), CIE contents after
resolving the personality field, personality names, exception tables
and types. Both routers have no personality or table. The other 14
use rust_eh_personality, identified by the comparator at 0x5cad7b0.
Their LSDA entries total 478 bytes. Mutating the first byte of each
CIE, frame program and present LSDA produces 46 detected differences.
This comparison resolves pointers by referent. It gives no raw address
or whole-section credit and registers no extra windows.

## Reproduce

From the repository root with Python 3.12.3, pyelftools, GNU patch and
rustc 1.95.0 (59807616e, LLVM 22.1.2). The frame check also needs the locked offline Cargo cache for the reference probe.
The Rust classifier library is built directly from the central probe's
path dependency. Edition 2021, -O, overflow checks, 256 classifier CGUs
and 16 probe CGUs with ThinLTO. Only the independent Rust tests execute.

```sh
p=research/work-items/RE-010-node115-nested-group-selection
python3 -B "$p/census.py" --write --tests
python3 -B "$p/census.py" >work/group-repeat.log
cmp "$p/offline.log" work/group-repeat.log
python3 -B "$p/frames.py" --write
python3 -B "$p/frames.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

No identity claim for linked placement, helper bodies, vtables, table
storage, allocator or full unwind sections. No gate change. Next isolate
the map iteration in 0x523f7f0 and 0x523ff20. The liquidation probe gave
1,863 bytes against 1,829, so those two calls have destinations only.
