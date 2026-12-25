# RE-009 #3910 · Two Foundation L1Map insertions reached by L4 writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static, non-UI. No captured program or linked probe ran. Addresses are ELF VAs.
Source reference `f38c59b0144e93ca2a9c3a81fa51678e0bbf7b21` with the
attached Storage work. Both prior rows also agreed at upstream
`994184598469a56a96b80e896f9828b17449ee20`.

Issue #3910 asked to rebuild one insertion and compare the other’s callees.
The [first](../RE-001-foundation-insert-2dc2a60/) and
[second](../RE-001-foundation-sink-2dc31b0/) #3906 studies already
reproduced their unlinked instruction bytes. Two direct helpers per caller
were one byte short. Here one Rust library emits both complete insertions
and all their direct callee shapes. Every relocation is predicted before
revealing either body. The functions remain **Foundation**. Their users in
the L4 producers do not establish a Storage implementation or a complete gate.

## Results

| Caller | Size | Stride | Unlinked raw | Equal outside fields | Prior registry raw | Placed raw |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x2dc2a60 | 1,872 | 208 | 1,773 | 1,772/1,772 | 1,773 | 1,872 |
| 0x2dc31b0 | 1,872 | 200 | 1,773 | 1,772/1,772 | 1,837 | 1,872 |

The 134 additional equal byte positions are in existing windows.
[previous.json](previous.json) preserves both candidates. The second had
16 fields placed by the [copy registration](../RE-001-node115-exact-copy-registration/).
The earlier `check_copy.py` now fails on `source_body_sha256` because it
expects that row to still point to the original zero-field object. The replay
checks the original compiler digest through `compiled_source`, reproduces the
16-field revision separately and verifies all earlier referents, extents and
digests. These checks occur **after** prediction. Neither prior body is an
input to the binding search.

The original [reference checker](../RE-009-i3910-storage-reference-check/)
compared both Rust instances to both FDEs. [records.json](records.json)
contains the two records selected by worker stride, with 28 code, 14 symbol,
four data and four Location fields. All 50 passed `verify.check`.
Its recursive checks follow the rules in `deep.py`, including alternate
compiled forms and the fallback to matching function shapes. This classification
alone cannot prove every transitive reference. [comparison.json](comparison.json)
records independent placement, the exact object hashes, raw bytes, alternatives,
incoming sites, 80 disjoint witness functions and the exception rows.

## Code and bindings

[build.sh](build.sh) uses the existing MIT Rust key and recursive layout
models, allocator shim and borrowing specialization. The same insert function
pointers are retained in a non-inlined public rlib function. An otherwise
empty driver links the library under ThinLTO. Only the driver’s post-ThinLTO
ET_REL objects enter the comparison. Retaining the root in the library gives
an indirect call through the GOT at +0x174 of `BTreeMap::from_iter` and +0x29
of `VecDeque::insert_mut`. With automatic inlining, the corresponding direct
calls leave those helpers at 430 and 315 bytes, while the insertions alone
still match. The positive helpers span 431 and 316 bytes. This shows why
matching just the two callers can hide an incorrect link.

The replay masks both 1,872-byte texts, both complete FDEs and both exception
tables with 00, then with a5, before searching. Guarded reads reject either end
of every hidden range. The two passes must return identical choices. The
hypotheses were developed on this known image. This is a reproducible
within-image prediction with disjoint inputs, with no claim of out-of-sample
validation or of the original linker configuration.

1. The two L4 wrappers at 0x273bb10 and 0x273bd20 reference
   `info_server/src/save_l4_snapshots.rs` at line 51, columns 80 and 45.
   They call four complete 2,099-byte workers. Each worker links an insert
   at +0x363 to a vector drop at +0x754. The compiler produces distinct
   202-byte vector templates for the two strides. Each template matches
   eight candidates. Two workers per stride agree on the iterator, deque,
   short destructor and recursive record. A separate E8/E9 census with
   enclosing FDE disassembly finds incoming calls at 0x22b67f3 and 0x22b80b3
   for 208, and 0x22b7033 and 0x22b7873 for 200.
2. Four exits in the tree-to-vector collector must call that same iterator.
   The opposite conversion’s two cleanup routes must reach the worker’s short
   drop and deque. The deque’s bucket drop narrows five ring insertions to
   one. Two bulk-loader cleanup edges narrow three vacant-entry candidates
   to one. The 706-byte binary search has one matching FDE.
3. Of six complete 952-byte drops per stride, only one has no direct E8/E9
   user outside the pair. Use it for the local section at +0x729. It is
   also the nearest same-stride copy. For the promoted import at +0x73e use
   the destructor shared by the worker’s iterator and its exceptional guard.
   A nine-codegen-unit build emits the identical promoted symbol for this
   import and the iterator’s +0x82 field. The primary 256-unit build uses
   different promotion suffixes. The nine-unit build's local drop has only
   251 bytes and is rejected as a complete model. Neither its code nor its
   operands replace anything in the primary build. Both choices agree with
   the nearest corresponding cleanup in each of two independent L1Map callers
   (0x2dbe650 and 0x2dc17f0). These sharing and locality assumptions do not
   establish the original codegen partition or exclude indirect users.
4. Seven failure paths in five other L1Map insertions agree on the same
   message and `base/src/l1_map/entry.rs` Location at 64:17. Twelve copies of
   the message and five descriptors had the right contents. The selected
   ones are 0x5ee15f and 0x642faf0. The dynamic pointer selects the sole
   compiler path at 0x4402cd. The deallocator and personality are identified
   by complete disjoint linked slices. The panic helpers have unique
   matching compiler shapes and GOT slots. Dynamic imports establish
   `memcmp` and the `_Unwind_Resume` PLT stub.
5. For each caller the 11 PLT32, ten GOTPCREL and four PC32 fields have
   addend minus four. Write the selected address plus addend minus the
   field VA into the original compiler field. All 21 call instructions
   and four LEAs per insertion are covered. No final mask remains.

| Field offset | Rust role | 208-byte rows | 200-byte rows |
| --- | --- | --- | --- |
| +0xc8 | Vec from tree iterator | 0x234fb30 | 0x235fc00 |
| +0x132, +0x343 | Tree iterator drop | 0x2480b30 | 0x24832e0 |
| +0x1bb | Tree from deque iterator | 0x23b5020 | 0x239f4d0 |
| +0x299 | Deque insertion | 0x24c0350 | 0x24bb5a0 |
| +0x2ae | Deque drop | 0x25006c0 | 0x24ff0b0 |
| +0x5f3 | Tree vacant entry | 0x26d6fb0 | 0x26dcf60 |
| +0x729 | Local value drop | 0x2dd7600 | 0x2dd80f0 |
| +0x73e | Promoted value drop | 0x2428410 | 0x2428930 |

## Unwind and data

The separate unwind index bounds the hidden FDEs. The next exterior FDE
supplies the shared CIE and the following LSDA start. Subtract full compiler
table lengths to predict both LSDAs. Compare 168 FDE bytes at 0x11a5134 and
0x11a5188, 152 LSDA bytes at 0x282020 and 0x28206c, one 32-byte CIE at
0x103d604 and 16 index bytes at 0xbee264. The comparison retains all zero
padding, the CIE backlink, personality pointer, range, PC, LSDA pointer,
CFI and the 22 call-site rows. The index itself is an input, checked for
consistency. The other 320 FDE and LSDA bytes were withheld. Existing data
rows already cover the index, FDEs, CIE and 73 bytes per table. No new unwind
claim is proposed for the six trailing padding bytes. The message and
descriptor also have existing data rows.

[entry.bin](entry.bin) is the entire 25-byte compiler `.rodata.str1.1`
section including the terminating NUL. At the upstream pin above,
[0x4402cd, 0x4402e6) intersected none of the 183,937 registered data
intervals across the inline and shard lists. The optional proposal includes
this literal separately. No GOT slots, shared helpers, inferred nominal
types, linker fidelity, runtime behavior or whole ELF equivalence are claimed.

## Replay

From a Linux x86-64 checkout with Rust 1.95.0, Python 3.12, Capstone 5.0.7
and NumPy 2.3.5, run the following offline. Use the original #115 image as
read-only input. Linking allows unresolved references to drive code generation.

```sh
p=research/work-items/RE-009-i3910-historical-pair
(cd "$p" && sha256sum -c MANIFEST.sha256)
nice -n 17 bash "$p/replay.sh"
python3 -B "$p/proposal.py" > work/historical-pair-proposed.json
```

[offline.log](offline.log) records two fresh positive builds, the
alternative partition and inline controls, and the complete static replay.
[controls.json](controls.json) preserves both swapped reference sets,
each of which fails five fields, and the wrong-size helpers. Exchanging
all nine differing destinations passes the relocation mask and fails raw
comparison. Negative checks also reject 102 alternate copies, all 50
omissions, shifts and destination changes, 4,112 code and metadata byte
flips, 25 path flips, altered extents and shifted starts. The proposal
preserves both window IDs, owners, prior candidates and original evidence.
No registry is edited by these commands.
