# RE-006 #3915: Do the orderbook windows registered since 2026-12-18 05:00 UTC hold up when re-derived from the #115 bytes?

- Component ID: `orderbook` (issue #3915, task RE-006), identity gate. The issue
  closes the gate only after an independent review with reproducible commands.
  This packet re-derives the comparison of the 205 `orderbook` windows
  (198,346 B, 53 packets) that were missing from the registry at `6bc3e49351`
  (main on 2026-12-18 05:00 UTC) and present at `7278bdc256`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: review base
  `7278bdc256` (origin/main, 2026-12-19), selection base
  `6bc3e493511d23402f4d67afc545009dde782961`. The probe bytes are the
  committed excerpts that the registry names. Nothing was rebuilt.
- Claim status: observation. `verify.py` reads the ELF and, for each window,
  the registry entry (extent, digests, excerpt, relocation list) and the
  per-field records it points to. It does not read the registry's comparison
  results or the packets' difference offsets and verdicts. It loads the image
  and FDE extents through `tools/x86_115.py`, parses `.rela.plt`, `.dynsym`
  and `.dynstr` itself, and decodes with capstone 5.0.7. Inference is marked
  where used (how the raw-compared operands were produced).
- Scope included: the 205 windows listed in [records.json](records.json).
- Scope excluded: whether each probe callee is the same function as the
  target callee (no probe ELF is committed; only symbol consistency inside a
  window and import names are checked), CIE and CFA, whether the committed
  sources still build the probe bytes, and the packets' own placement checks
  (not re-run).

## Reproduce

From the repository root, with Python 3 and capstone 5.0.7. The node binary is
read as bytes and never executed. About 12 s.

```sh
p=research/work-items/RE-006-i3915-orderbook-window-revalidation
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff "$p/verify.log" -
```

`--write` selects the windows again from the registry at the selection base and
rewrites `records.json`. Without it, `verify.py` re-derives every recorded
window from the current registry and requires equality with `records.json`
(callee registration counts excepted, since they grow), every window confirmed
and every control rejected.

## Evidence

The verifier is the MIT verifier of
[RE-010-i3924-dispatch-window-revalidation](../RE-010-i3924-dispatch-window-revalidation/README.md)
with its checks 1 to 9 unchanged: exact FDE extent; target and probe digests;
every differing byte inside a declared four-byte field; equal instruction
boundaries; every field the rel32 of a direct branch or the disp32 of a memory
operand; a kind that fits the instruction and the destination class; recorded
claims equal to the decode; one address per probe symbol; import names equal
to the dynamic symbol the GOT slot or PLT jump slot binds.

Three changes for the orderbook packets:

1. Claims they record under other names are checked, not skipped. `dest`,
   `expected` and `target` must equal the decoded destination; `target_fn` and
   `resolved` the qword that `.rela.dyn` fills at that GOT slot;
   `callee_bytes` the size of the FDE that starts at the destination; `plt`
   whether the destination is a PLT entry; `section` the target section that
   holds the destination, or a `.rodata.*` input section the linker merged into
   it; `literal` the target bytes at the destination. Probe-side facts
   (`linked`, `base`, `linked_fn`, `linked_size`, `function`, `iterator`,
   `iterator_symbol`, `line`, `column`, `callee_equal`, `filled_in_source`)
   are listed and not checked. Any other key still fails the window.
2. Windows without relocation rows get every control that does not need a
   field (probe byte flip, field over an opcode, one byte short).
3. Check 10, a census of PC-relative operands. Every rel32 branch whose
   destination is outside the window, and every RIP-relative disp32 whose
   destination is outside it, is a field that a relocatable compile leaves to
   the linker. An operand with no declared field is compared raw.

## Results and limitations

`verify.log` holds the full output. Checks 1 to 9:

- 205 of 205 windows confirmed, 198,346 B. 1,610 declared fields (PLT32 728,
  GOTPCREL 504, PC32 378) decode as their kinds. Destinations: FDE start 650,
  GOT slot holding an FDE start 438, `.rodata` 204, `.data.rel.ro` 170, PLT
  82, imported GOT slot 66.
- 4,902 bytes differ, all inside fields; all 191,906 bytes outside fields are
  equal.
- 467 recorded claims equal the decode: `dest` 134, `destination` 123,
  `expected` 54, `section` 45, `literal` 43, `target` 42, `target_fn` 20,
  `callee_bytes` 4, `plt` 1, `resolved` 1. 273 probe symbols each reach one
  address. 148 fields land on an imported GOT slot or PLT entry; the 32 that
  name a symbol name the one the target binds.
- 668 of 703 code destinations of declared fields are registered windows; 32
  distinct callees are not (`records.json`, `callees`).
- Controls: 913 corruptions (probe byte, field moved, kind swapped, field
  over an opcode, window one byte short, recorded destination or GOT value
  moved, symbol of another field, import renamed), all rejected.

Check 10 (observation): the 205 bodies hold 3,729 PC-relative operands that
leave their window. Every declared field is one of them. 2,119 have no field,
in 92 windows (126,772 B): 89 windows (125,005 B) register no relocation rows at
all, and 3 declare some. Their destinations: FDE start 929, GOT slot filled
by a RELATIVE relocation 497, `.rodata` 342, `.data.rel.ro` 256, PLT 55,
imported GOT slot 40. No branch leaves a window through a rel8.

These figures are for main `7278bdc256`. At `cc5c7fb130` (first version of
this packet, `dbd01714cd`) 1,714 fields were declared and 2,015 operands had
none: since then `3d74f9521f` placed the last 104 operands of the six
`book-cleanup` windows, and #12105 (`84bae5372e`, RE-001 #11355) filled the
operand fields of the copy windows from their source windows' #115
destinations, keeping their rows (6,220 differing bytes became 4,902).

| Packet | Windows | Bytes | Raw-compared / PC-relative operands | File named `unplaced` |
|---|---:|---:|---:|---|
| RE-006-book-cleanup-194c500 | 6 | 45,498 | 540 / 540 | no |
| RE-006-user-remove-4ddf270 | 10 | 9,176 | 116 / 116 | no |
| RE-006-twap-json-2d27b80 | 12 | 8,345 | 251 / 251 | no |
| RE-006-i3915-twap-sweep | 4 | 6,376 | 52 / 52 | `unplaced.bin` |
| RE-006-i3915-perp-rows | 4 | 5,712 | 163 / 163 | `unplaced.bin` |
| RE-006-i3915-twap-user-cancel | 4 | 5,480 | 40 / 40 | `unplaced.bin` |
| RE-006-book-cloid-4800900 | 2 | 5,407 | 132 / 132 | no |
| RE-006-twap-state-2d28220 | 6 | 5,053 | 121 / 121 | no |
| RE-006-i3915-twap-due-drain | 4 | 4,660 | 40 / 40 | `unplaced.bin` |
| RE-006-i3915-mid-builders | 4 | 4,024 | 84 / 84 | `unplaced.bin` |
| RE-006-twap-seq-1846b90 | 4 | 3,884 | 108 / 108 | no |
| RE-006-level-iter-5252e30 | 5 | 3,538 | 88 / 88 | no |
| RE-006-i3915-twap-cancel-all | 4 | 3,000 | 20 / 20 | `unplaced.bin` |
| RE-006-twap-spec-2d2b7f0 | 4 | 2,618 | 100 / 100 | no |
| RE-006-point-json-2d1f140 | 3 | 1,767 | 36 / 42 | no |
| RE-006-i3915-trailing-text | 1 | 1,675 | 70 / 70 | `unplaced.bin` |
| RE-006-i3915-slab-row | 1 | 1,604 | 39 / 39 | `unplaced.bin` |
| RE-006-i3915-twap-take | 2 | 1,558 | 14 / 14 | `unplaced.bin` |
| RE-006-i3915-twap-user-count | 2 | 1,426 | 8 / 8 | `unplaced.bin` |
| RE-006-i3915-book-user-iterator | 2 | 1,202 | 6 / 6 | `unplaced.bin` |
| RE-006-spot-schedule-4821900 | 1 | 1,172 | 25 / 25 | no |
| RE-006-twap-heap-38cb000 | 2 | 1,145 | 23 / 23 | no |
| RE-006-i3915-twap-secondary | 2 | 1,044 | 24 / 24 | `unplaced.bin` |
| RE-006-i3915-perp-children | 1 | 892 | 10 / 10 | `unplaced.bin` |
| RE-006-order-convert-3b83d70 | 1 | 417 | 5 / 5 | no |
| RE-006-twap-duration-391ac90 | 1 | 99 | 4 / 4 | no |

The three `point-json` windows declare 2 of 14 operands each; the six
`book-cleanup` windows declared 17 or 18 of 90 before `3d74f9521f`. `book-cleanup` commits `placed.bin` and
`twap-json` a `raw.bin` (generated with `bodies.bin`); neither was read here.

What this means (inference from the packets' own READMEs, for example
`RE-006-i3915-twap-take`: "Placements use observed #115 targets"): these
packets compile a relocatable body, then write each relocation field as the
#115 destination minus the field address, and register the placed bytes. A
relocatable compile leaves these fields to the linker, so a probe can hold
the #115 displacement only if it was filled or linked at the #115
destination. So for these 2,119 fields the registered bytes come from the
target, the registry records no symbol, kind or addend for them, and the
catalogue counts them as raw-equal. (#12105 also fills copy fields from #115
destinations but keeps their rows, so checks 1 to 9 still cover those.)
The windows are still equal outside relocation fields, which is what
checks 1 to 9 confirm. But for these fields "each relocation destination
checked" cannot be re-derived from the registry. It rests on each packet's own
placement check, which this packet does not re-run.

Limitations: the classification relies on capstone's operand decode and does
not cover RIP-relative operands inside the window or absolute addresses (none
were expected in PIE code). Probe callees are not compared with target
callees. The selection is by registry id at two commits; a window re-cut under
a new id in that period is counted as new.

Next step: re-register the 35 windows of the 13 `RE-006-i3915-*` packets
above from their committed `unplaced.bin`, with the relocation rows their
packets record (`RE-006-i3915-twap-take/windows.json` keeps them under
`fields`; check each packet's format), so that these comparisons become
relocation-qualified and this verifier checks their destinations. The other
13 packets need their unplaced bytes and rows committed first. No registry or
gate change here.
