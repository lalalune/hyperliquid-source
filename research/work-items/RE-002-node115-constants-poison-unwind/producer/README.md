# RE-002 #3909 · Initial constants errors and competing EOF

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Linked ELF VAs throughout. [Before](before.log) records the four stub
contracts in the earlier name-flow study. [After](offline.log) checks
the producers and their consumers directly. Names follow the existing
constants JSON errors and serde_json helper comparisons in docs/PROGRESS.md.

## Observations

From 0x17785f0 the call at 0x1778698 resolves to 0x17783e0.
There are three distinct tags in play.

* Initial read at 0x177843c goes to 0x5ca4940. In its 0x5c75580
  helper, read returning -1 retries errno 4. Other errno values here
  become (errno << 32) | 2 at 0x5c757d3, returned in RDX with EAX=1.
  Even on invalid UTF-8, CMOVE at 0x5ca4c40 substitutes the static
  0x64c2dd0 diagnostic only for a clear read flag. An existing error
  wins. Both cases store 1<<63 and the error word. NEG overflow
  bypasses parsing and calls 0x1778770 directly. Low bits 2 and 0
  both skip dynamic destruction. The reader selects 33.
* After a successful read, consider a decoded quoted name of length
  0, 1 or >=14. Unsigned length minus two exceeds 11 at 0x177410b.
  The miss passes 79 expected names to 0x1777fd0. The nonempty arm
  uses format 0x4365be and calls 0x1778bd0 with aligned arguments.
  The formatted string reaches make_error 0x5c53f00 via slot 0x64e14f0.
  At 0x5c542ae the five words are **0**, pointer, length, line, column,
  copied into the 40-byte allocation at 0x5c542d0 on success.
  The classifier's outer byte **1** carries this pointer at +8.
  The quoted reader calls 0x1778060. Nonzero line preserves the box.
  Zero line takes 0x1776c20 to 0x5c54800, copying the first 24 bytes
  into a fresh 40-byte allocation with new coordinates and freeing
  only the old shell. Either way the message kind stays zero.
* The quoted reader reports 79, converted to error byte 1 at 0x1773106.
  The object path saves its pointer in R12 at 0x1777c43 and sets BPL=1.
  If cursor >= length at 0x1777bb8, 0x1777bf3 creates a second error
  (code 3 via 0x1775ee0). At 0x1777c0c the set flag makes the reader
  drop and free that second box in R15, then position-check R12 again.
  With BPL clear (0x1777a35), 0x1777e62 adopts R15 instead.
  The document error skips the end check. At 0x17784ce kind zero
  releases a nonempty message then the box and selects 33. Only
  **inner** kind 1 routes +8 to 0x1778770.

Inference on normal returns is that an unknown name survives a competing
object EOF. Neither this creator nor the initial errno path explains a
kind-1 JSON box. Other parser producers, other read exits, unwind behavior
and runtime reachability remain open. Next inspect string decode errors.
No captured execution, build comparison or gate claim.

## Replay from repository root

```sh
set -e
p=research/work-items/RE-002-node115-constants-poison-unwind/producer
w=work/3909/producer
mkdir -p "$w"
base=$(head -1 "$p/before.log")
git show "$base:research/work-items/constants-static-name-flow-115/stubs.tsv" |
  grep -E 'unknown_variant|position|^slot.read|drop_io' | diff - <(tail -n+2 "$p/before.log")
python3 -B "$p/check.py" > "$w/plain.log"
python3 -OB "$p/check.py" > "$w/optimized.log"
cmp "$w/plain.log" "$w/optimized.log"
cmp "$w/plain.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

34 selected instruction sequences, 11 relocations and two literal checks.
The log retains raw bytes. For operand checks the script folds spaces,
removes symbol annotations and PTR widths and resolves RIP operands to VAs.
It rejects 34 shifted starts and three decoded operand or condition changes.
These are static checks of selected edges, without a complete CFG proof.
