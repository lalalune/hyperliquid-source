# RE-012 / #3921: spot-state destruction inside subAccounts rows

Component: info-api. Worker 41; new evidence packet only; no gate change.
Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout: `cb15c9fcd879111089a08a3414a90304580cd034`.
Initial inspected main: `42a0081a4`; pre-commit fetch: `c3576bc3a`.
Static observations with explicitly
qualified source-type inferences. No target execution or emulation.

## Question and overlap

The previous subaccount-unwind packet leaves `0x2314660` opaque after the
row's name and clearinghouse vector have been destroyed. This packet resolves
that entire 764-byte function and its 187-byte map cleanup helper. The prior
spot-state-reply packet addresses construction, and spot-state-json-schema
addresses serialization; neither describes these destructor bodies. Address
searches of latest-main packet READMEs found no coverage of `0x2314660` or
`0x22fdcc0`. The seed catalogue supplies no inferred seeds. The byte catalogue
already identifies `0x24465c0` as alloc BTreeMap IntoIter::dying_next; this
packet uses that as an attribution lead and takes no new implementation credit
for it. Its caller's ownership branches are the new evidence.

## Evidence

All addresses are unrebased ELF virtual addresses. Exact FDE boundaries:

| Function | Exclusive range | Bytes |
|---|---|---:|
| Flattened response-state destruction | `0x2314660..0x231495c` | 764 |
| Single optional-map destruction | `0x22fdcc0..0x22fdd7b` | 187 |

`observations.json` records FDE/CIE/LSDA addresses, complete-body SHA-256,
all direct branch edges, calls, GOT relocation types/targets and LSDA call-site
rows. `raw.txt` contains only these two complete small bodies and their tables.
Actual target xrefs at `0x2329052` (call) and `0x230f3fc` (tail jump) both reach
`0x2314660`, connecting the previous row-loop and complete-row destruction to
this helper without relying on a narrative address association.

### Two vectors are destroyed before the three maps

The following are observed native layouts, relative to the flattened state:

| Descriptor capacity/pointer/count | Element stride | Element allocation capacity/pointer |
|---|---:|---|
| `+0x10/+0x18/+0x20` | 128 | `+0x50/+0x58` |
| `+0x28/+0x30/+0x38` | 40 | `+0/+8` |

Each loop visits **count**, skips an element deallocation if its capacity is
zero, and supplies its pointer and capacity to the allocator helper with EDX=0.
After the loop, nonzero descriptor capacity releases backing bytes capacity*128
or capacity*40. Count zero skips element reads but does not skip a nonzero
backing allocation. The first stride uses `sub r12,-128`, not a backwards step.
Names such as balance/escrow and their embedded coin strings are layout-role
inferences consistent with the existing producer and serializer packets;
this packet proves offsets and ownership, not nominal Rust types.

Every allocator call/tail call resolves through slot `0x64df4a0`,
R_X86_64_RELATIVE target `0x635de30`; the two register-indirect loop calls have
explicit in-body R13 slot loads. Allocator internals remain outside scope.

### Three optional maps have the same representation dispatch

Fields start at `+0x40`, `+0x60`, `+0x80`. For each leading word C:

- C=`0x8000000000000000`: NEG raises overflow, selecting a tree drain.
- C=`0x8000000000000001`: skip, consistent with the serializer's absent niche.
- C=0: skip, consistent with an empty linear allocation.
- Otherwise: deallocate pointer at field+8, byte count C*16, EDX=0.

The final linear branch restores the frame and tail-calls the allocator.
No element destructor is invoked for these linear 16-byte entries. These
observations do not imply arbitrary high-bit capacities are valid values.
Boundary predicates include MIN-1, MIN, MIN+1, MIN+2 and u64::MAX solely to
check the branch distinction, not malformed-descriptor behavior.

The tree arm reads root at field+8. A nonzero root builds two iterator edge
records from root and field+16, initial index zero and presence one; field+24
is copied as remaining count. A zero root initializes both presence words and
remaining count to zero, without reading field+16/+24. Each arm then calls
`0x24465c0` repeatedly until output word 0 is zero, including one call for an
empty root. Returned entries require no further destructor here. BTreeMap
iterator identification comes from the existing sysroot comparison; deeper
node deallocation and iterator exception behavior are not re-proved here.

### Exception ordering and the complete single-map helper

The LSDA selects these landing pads:

| Call | Landing pad | Subsequent field cleanup |
|---|---|---|
| First map drain `0x23147b6` | `0x2314936` | field +0x60, then +0x80 |
| Second map drain `0x2314856` | `0x2314931` | field +0x80 only |
| Third map drain `0x2314916` | zero | no later field |

Both actual cleanup calls invoke `0x22fdcc0`, then resume at `_Unwind_Resume`.
They share an action-1 range to `0x2314956`, which calls GOT `0x64df4c0`
(resolved target `0x1680cab`). Its action/type semantics remain unresolved.
Zero landing pads and omitted call-site coverage are recorded as such; they
are not a proof of non-unwinding imports or complete transitive cleanup.

`0x22fdcc0` handles exactly one field: NEG/JO selects tree; NEG/JAE skips
zero because NEG sets carry iff its operand is nonzero; equality with MIN+1
also skips; all other values tail-call the same C*16 deallocation. Its tree
construction and drain have the same observations as the inlined versions.
It has no LSDA. In particular, this is not a signed-negative test, and cleanup
of the second map does not repeat cleanup of the failed current map.

## Replay and validation

From repository root, offline, no arguments required:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-ownership-spot-state-drop/replay.py
(cd research/work-items/RE-012-i3921-info-api-ownership-spot-state-drop && sha256sum -c MANIFEST.sha256)
```

The default replay reads only and does not modify tracked files. Optional
`--record` regenerates observations/raw output. Python 3.12.3, Capstone 5.0.7
x86-64 detail mode, pyelftools, repository `fde_extents` parser. LSDA parsing
supports omitted LPStart, omitted/0x9b type encoding and ULEB call-site entries;
unsupported encodings fail closed. Action/type tables are not interpreted.

Passed: full ELF authentication, two exact FDEs, complete decoding,
instruction-aligned CFG and LSDA ranges, two caller xrefs, 67 semantic anchors,
five call-to-pad expectations. Twelve in-memory mutations are rejected before
saved-record/hash comparison, covering count/capacity, strides, pointer offset,
allocation scaling, sentinel, overflow/carry branches and staged cleanup.
Eight arithmetic NEG/sentinel controls and three half-open LSDA start/last/end
controls pass. `offline.log` retains results. No normalization masks.

`make doctor verify` passed (log: `work/worker41-doctor-verify.log`), including
9,666 packet manifests / 70,634 entries, one grandfathered absent-file row.
`make -j2 reproduce` passed (log: `work/worker41-spot-drop-reproduce.log`).
No builds run. Full suite/catalogue remain coordinator-owned, not claimed.

## Remaining gaps

Independent Rust implementation and two-build comparison: not yet measured.
No byte-identity credit, whole-component ownership claim, or gates changed.
The state producer's inner construction, BTree iterator's transitive helper
closure, allocator internals, action/type tables and the action-1 target remain
open. This closes the previously opaque response destructor's own normal CFG
and its field-to-field cleanup ordering, not full exception closure. Next
bounded question: resolve action-1 type metadata and target `0x1680cab` for
these response cleanup paths.
