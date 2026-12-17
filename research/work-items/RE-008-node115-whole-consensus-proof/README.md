# RE-008 #3926 — validator history range construction and consumption

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Component `consensus`.
This packet tests the unresolved `History::through` boundary in
`src/node115-consensus/src/proposer/history.rs`. The earlier
`RE-008-proposer-selection-115/PROOF.md` describes both search paths.
The new result is an independent Rust build matching the dispatch, deque and
tree bodies, with compiler relocation targets checked through both consumers.

## Evidence

The following are **six candidate comparisons** for coordinator review. Each
column gives an ELF VA. Both providers and their last-record extractors are
already registered and excluded from the new count.

| History | Provider | Dispatch | Deque partition | Tree span | Tree last |
|---|---|---|---|---|---|
| Stake | 0x595e5c0 | 0x4dce480 | 0x57f35c0 | 0x4d391b0 | 0x51f5620 |
| Jailed | 0x595c3a0 | 0x4dce7b0 | 0x57f2b50 | 0x4d38fd0 | 0x51f5470 |

Each dispatch matches 232/247 raw bytes, each partition 234/234 and each
tree span 468/472. Total 1,868/1,906 raw, 1,906/1,906 after evaluating ten
four-byte object relocations. No blanket displacement mask. The two dispatch
functions implement consensus selection. The four specializations use Rust
alloc code and need dependency attribution, even where a consensus caller is
the only known consumer. No exclusive ownership claim.

### Observations

* The provider call sites and raw bytes are in `offline.log`. After dispatch,
  tag 2 takes the tree extractor. Tag 1 selects the second nonempty slice
  or falls back to the first. The providers subtract 64 and 32 respectively
  from the chosen end pointer and address the value eight bytes into the row.
* At dispatch +0x1a, negation overflows for the high-bit-only word, selecting
  the tree case. The nonempty tree call receives the root, height and upper
  bound. The other branch passes a reference to the saved query to partition,
  checks its result against length and constructs the two slice intervals.
  Both deque bodies test the first wrapped key unsigned against the query,
  then binary search the selected slice. The comparison includes equality.
* The verifier reads signed PC-relative initial locations and ranges from
  actual .eh_frame records, checks complete instruction decoding and direct
  branch boundaries, and follows the two provider calls in each lane.
  Compiler symbols from dispatch PLT32 relocations select the two helpers.
  The tree PC32 reference selects a four-entry table. Both indirect jumps
  use r11. Every table destination equals its object section relocation
  result and lies on a decoded instruction. Both tables reject a one-bit
  displacement change after input authentication.
* For text the verifier evaluates S + A - P with A = -4, using the GOT slot
  for GOTPCREL. It checks five R_X86_64_RELATIVE writers, including two GOT
  bindings to registered core panic helpers and three source locations.
  Path bytes, lengths, line and column match after rustc source-root remapping.
  The log ends each comparison row with the unlinked object body SHA-256.
  The already registered alloc extractors were independently rebuilt through
  next_back, including eight further relocation fields.

### Inferences and limits

The observed specialization is consistent with an inclusive upper bound
followed by predecessor selection. Sorted logical keys are assumed. Payloads
are opaque aligned words. Their internal types, the original enum spelling,
compiler configuration uniqueness and upstream history construction remain
open. The tests exercise independent Rust only. No target execution, complete
exception metadata comparison, recursive panic closure or whole-node claim.

The base catalogue has exact spans for 721 of 850 mapped entries across all
components. The other 129 entries sum to 342,784 bytes, including bracketed
leads whose ownership remains uncertain. Only stake dispatch and stake
partition occur in that inventory among the six candidates. All six have
zero overlapping catalogue windows. The additional four were reached through
call edges. This discrepancy precludes using either list as a denominator.
Outstanding examples include the timeout loop at 0x2e098e0 (30,816 bytes)
and QC processing at 0x2e157c0 (16,437 bytes). Their complete comparisons,
outbound and indirect targets, and associated data remain outside this proof.
Identity stays false. No registration or gate edits.

## Reproduce

From the repository root on Linux AMD64 with Python, pyelftools 0.32,
Capstone 5.0.7 and installed rustc +1.95.0, run

```sh
P=research/work-items/RE-008-node115-whole-consensus-proof
mkdir -p work
python3 "$P/verify.py" --snapshot >work/whole-replay.log
cmp "$P/offline.log" work/whole-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Omit --snapshot for the binary proof independent of future catalogue edits.
The script builds temporary objects under work/ and runs only the Rust tests
it compiles. No Cargo dependencies. Tests include empty, equal, wrapped,
maximum and deep tree cases. A standalone one-unit deque probe produced 247
bytes against 234. The 16-unit build preserves both distinct partition
functions. An initial fixture draining the whole deque failed to force wrapping.
Individual front pops now force a split, checked explicitly.

Base checks ran with `make doctor` (passed before checkout fast-forward)
and `make verify` (first shell timed out during packet verification, retry
passed on the stated base with 39 imports and 9,673 manifests). Packet replay
and manifest checks are scoped to this change.
