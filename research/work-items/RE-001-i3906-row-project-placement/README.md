# RE-001 #3906 · Where does an unwind from the row projection land?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Addresses
are ELF virtual addresses and range ends are exclusive.

The [projection study](../RE-001-i3906-btree-key-collector/row-project-44dcd90/)
proposed an unplaced 481-byte callback and checked its four callees.
It left unwind equivalence open. Its [consuming fold](../RE-007-i3912-l1map-book-collect/)
already has a window. This replay checks the callback's own unwind
program and distinguishes two cleanup destinations in the fold.

## Which rows does the caller release?

* The callback at `0x44dcd90..0x44dcf71` has no language-specific
  data area (LSDA). In the two compiler objects its range, CIE, CFA
  program, absence of personality and absence of LSDA agree with
  the node. All four calls lie inside this one frame.
* The calling fold at `0x37131a0` loads its completed count into R14.
  The LEAs at `0x37131ed` and `0x37131f6` form a row pointer at
  base + 40 × count. The call at `0x371320f` belongs to the caller's
  action-zero interval [+105,+116). Its landing pad at +280 saves the
  exception in R15, reloads the base and passes R14 as count. It calls
  `0x36d87a0` before going to the shared resume edge at `0x37132ea`.
  The store at `0x3713259` and count increment at `0x371325d` only
  occur on a later path.
* In contrast, the caller's interval [+253,+278) selects +304. That
  pad first passes RSP+112 to `0x392ffe0` before calling the same slice
  cleanup. Both exceptional paths use a secondary action-one row
  routing a second unwind to the same cleanup-panic slot `0x64df4c0`.
* The [slice loop](../RE-001-i3906-foundation-relocations-wave5/)
  adds 16 before its first call to `0x392ffe0` and advances by 40.
  A second loop in its landing pad uses the same offsets and callee.
  This supports cleanup of the previously completed rows if the
  projection unwinds. The extra local at RSP+112 belongs to the
  later path. The callback's output is not added to the slice before
  its return.

## Static comparison

Two clean builds of the existing MIT [row.rs](../RE-001-i3906-btree-key-collector/row-project-44dcd90/row.rs)
reproduce the original archive hash. [records.json](records.json)
records the exact rustc flags, compiler identity inputs, CFI bytes,
two sets of call-site intervals and the following PLT32 assignments.

| Field offset | Start of call | Local role | Target |
|---:|---|---|---|
| 119 | 0x44dce06 | scan | 0x3c6dc40 |
| 294 | 0x44dceb5 | gather | 0x3dbd970 |
| 354 | 0x44dcef1 | collect | 0x457c740 |
| 425 | 0x44dcf38 | reduce | 0x451f270 |

Each field is four zero bytes in the object. The source agrees on
467/481 raw and 465/465 fixed bytes. Writing S − 4 − P into the four
fields yields [placed.bin](placed.bin), which matches all 481 bytes
without masks. S is the observed destination, P the field address.
These are explicit location assumptions. They do not predict the
link map or establish identity of the external stand-ins. Only the
projection receives byte credit. The 472-byte collector at `0x457c740`
remains unmatched and outside this window. The result changes no gate.
Next compare that collector's producer setup and exceptional return.

## Reproduction

From repository root on macOS arm64 with Python 3.14.5, Capstone
5.0.7, rustc 1.95.0 and the x86_64-unknown-linux-gnu target installed.
Only objects are emitted. Neither the probe nor the node is executed.

```sh
p=research/work-items/RE-001-i3906-row-project-placement
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_row_project_placement_115.py
```

The [log](offline.log) records the negative compiler run (mode byte
+232 instead of +224) and six pairwise swaps. The three build-free
tests also reject twelve relocation substitutions, three frame changes
and a swap to the later landing pad. To regenerate the evidence files
use `replay.py --write` with the same inputs.
