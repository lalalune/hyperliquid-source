# RE-010 #3920: paired registry commit unwind ownership

Component: dex-registry. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `c4957bebf` (earlier worker commits preserved). Static target inspection;
only independent Rust fixtures execute. No gate or new byte-identity credit.

## Question and overlap

Does the paired slot commit restore the registry and parallel DEX vector when
its second growth call unwinds? Which staged objects remain owned on each exit?

The prior annotation-state-projection packet left registry/parallel-slot
consistency open. `RE-007-node115-dex-registry-slot-lifecycle` already matches
the 429-byte commit body. The CGU-unwind packet compares unwind bytes.
`RE-010-node115-dex-disable-precedence/pair-commit` traces normal paired writes
but explicitly excludes unwind and models one logical paired slot. This packet
adds the concrete exception-table-to-CFG ownership proof, not another claim for
those previously matched bytes. Latest-main checks are in `verification.log`.
The seed catalogue has no inferred reference-address seeds.

## Binary observations

Original ELF VAs: full FDE `0x38b4550..0x38b46fd`, file offset `0x38b3550`;
FDE record `0x121da8c`, CIE `0x103d604`, LSDA `0x2cfc08`.
`observations.json` retains the body hash, all eleven decoded LSDA call-site
entries, their original bytes, four cleanup traces and concrete linked edges.
`contracts.tsv` retains selected instruction bytes. The whole FDE decodes
without gaps. All addresses and call boundaries are re-read from the target.

The new-pair path stages 0x200 bytes from the box and 0x510 bytes from box+0x200.
The +0x50 word of the latter is checked against the clearinghouse vector length.
The first append writes at that index, then updates the length at `0x38b4606`.
The second append uses the parallel vector's **own** length loaded at
`0x38b460e`; no comparison between vector lengths occurs in this helper.
The copy slot is a symbol-indexed relocation for `memcpy`, not a guessed
RELATIVE target. Growth slots resolve to `0x43bd1d0` (0x510 row) and
`0x43bc6e0` (0x200 row). Box release resolves to `0x635de30`, called with
size 0x710 and zero flags. These callees are edges, not newly proven bodies.

| Boundary | LSDA landing pad | Cleanup calls before resume | Registry effect already committed |
| --- | --- | --- | --- |
| First growth call `0x38b45de` | `0x38b46b5` | 0x510-row drop `0x38fb820`, 0x200-row drop `0x38f9d40`, box release | Neither append |
| Second growth call `0x38b461a` | `0x38b46a0` | 0x200-row drop, box release | Clearinghouse append and length increment |
| Mismatch-path first row drop `0x38b466c` | `0x38b46d2` | 0x200-row drop, box release | Neither append |
| Mismatch-path second row drop `0x38b4676` | `0x38b46cd` | Box release | Neither append |

Each cleanup trace ends at `_Unwind_Resume@plt` (`0x63f0a50`); none contains a
registry write or clearinghouse rollback call. The exception object in RAX is
preserved in R14 and passed in RDI to resume. The row passed to the first-growth
cleanup is the staging copy at rsp+0x718; mismatch drops the earlier copy at
rsp+0x208. Both denote the same staged clearinghouse ownership, not two owners.

Three cleanup-drop call-site entries carry action 1 and route to calls through
`0x64df4c0 -> 0x1680cab`. Their raw action/type bytes are pinned; general
personality/action-table semantics and that helper's body are not reconstructed.
They are distinct from the action-0 cleanup routes above. No claim is made that
these destructors actually unwind or that allocation failure is recoverable.

Normal mismatch returns tag 0x194 after dropping both staged rows and releasing
the box. Success returns 0x1a2 and the PDI. Selector one bypasses registry loads
and returns its scalar directly, including values outside any vector bound.

## Inference and independent fixture

Names such as clearinghouse, DEX, slot and PDI reuse the earlier layout evidence;
original Rust names/types remain inferred. Under ordinary helper semantics and
returning destructors, the cleanup preserves a completed first append if an
unwind crosses the second growth boundary. **This helper does not provide a
transactional rollback of the pair.** This is an ownership reconstruction, not
a claim about runtime reachability, an operational failure, or a vulnerability.

Successful appends preserve equal lengths if the incoming lengths were equal.
The helper does not establish that precondition: with starting lengths C and P,
it appends at indices C and P and leaves lengths C+1 and P+1. Existing-selector
success establishes neither bounds nor equality. The earlier annotation mapping
therefore still requires an invariant established outside this helper.

`ownership.rs` independently models these ownership transitions with distinct
row-drop markers and an allocation-shell marker. It uses synthetic unwind
points corresponding to the two actual growth-call boundaries. Five tests
cover 25 length pairs per growth boundary, 25 successful length pairs, 50 PDI
mismatch cases (including usize::MAX), and scalar pass-through boundaries.
The fixtures explicitly preserve old rows and check staged-row drop order.
Their synthetic failures apply only when the target growth call is reached;
they do not model capacity selection, OOM behavior, target destructors or
physical Rust layout. No compiler-byte comparison or source identity is claimed.

## Replay and validation

From repository root, offline:

```sh
python3 -B research/work-items/RE-010-i3920-dex-registry-ownership-commit-unwind/replay.py
```

No arguments are required; default replay leaves tracked files unchanged and
uses an automatically removed directory under ignored `work/` for the Rust
fixture binary. `--write` intentionally regenerates the two raw evidence files.
Python 3.12.3, Capstone 5.0.7 (x86-64 Intel), repository ELF/FDE readers,
rustc 1.95.0 (59807616e 2026-04-14), `--edition=2021 --test`, default debug
profile. Exploratory disassembly used GNU objdump 2.42. No network or target
execution is part of replay. No normalization masks are used.

Twelve controls reject selector, comparison, branch, length-store, receiver,
stride, cleanup jump, drop edge, growth edge and LSDA mutations below the digest
guard, plus FDE extent and whole-file digest mutations. Exact evidence equality
also pins every byte of the complete body by hash. `make doctor verify` and
`make -j2 reproduce` passed; full suite/catalogue are coordinator-owned.

Two initial replay authoring errors were corrected: the repository section
reader does not expose a `link` key (the symbol string is now resolved through
`.dynstr`), and the measured LSDA action/type tail is five bytes, not seven.
Neither failure is counted as a successful check; final replay passes.

## Remaining gaps

No new full function identity, destructor/helper closure, allocator behavior,
complete LSDA personality reconstruction, whole-program rollback guarantee or
whole-ELF claim. Arbitrary callee side effects are outside the caller proof.
The unwind contract assumes the actual call is reached and unwinds according
to its LSDA. Registry-vector equality across initialization/deserialization and
all other mutations, plus the local asset-index bound, remain open. Next bind
those constructors to the invariant used by the annotation lookup consumer.
