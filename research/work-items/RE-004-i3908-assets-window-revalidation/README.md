# RE-004 #3908: Do the assets windows registered since 2026-12-18 05:00 UTC hold up when re-derived from the #115 bytes?

- Component ID: `assets` (issue #3908, task RE-004), identity gate. The issue
  says to close the gate "only after independent review with reproducible
  commands". This packet re-derives the comparison of the 165 `assets`
  windows (168,160 B, 68 packets) that were missing from the registry at
  `6bc3e49351` (main on 2026-12-18 05:00 UTC) and present at `5de5e7f0fb`
  (main on 2026-12-19 09:50 UTC).
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: review base `5de5e7f0fb` (origin/main,
  2026-12-19 09:50 UTC), selection base
  `6bc3e493511d23402f4d67afc545009dde782961`. The probe bytes are the
  committed excerpts that the registry names. Nothing was rebuilt. A first
  pass at `72d9b8bf29` (05:51 UTC) selected 141 windows; at `5de5e7f0fb`
  those 141 records re-derived unchanged (identical `verify.log`), and
  `--write` added the 24 windows (54,554 B, 7 packets) registered in between.
- Claim status: observation. `verify.py` reads the ELF and, for each window,
  the registry entry (extent, digests, excerpt, relocation list) and the
  per-field records it points to. It does not read the registry's comparison
  results or the packets' difference offsets and verdicts.
- Scope included: the 165 windows listed in [records.json](records.json).
  Four of them (2,365 B: `node115-re004-spot-user-check-*` and
  `node115-re004-bole-pair-values-4215360`) were registered by this lane in
  this round, so for those four the review is not independent.
- Scope excluded: whether each probe callee is the same function as the
  target callee, CIE and CFA, whether the committed sources still build the
  probe bytes, the packets' own placement checks (not re-run) and the
  function denominator (`total_function_windows`), which the gate also needs.

## Reproduce

From the repository root, with Python 3 and capstone 5.0.7. The node binary is
read as bytes and never executed. About 10 s.

```sh
p=research/work-items/RE-004-i3908-assets-window-revalidation
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff "$p/verify.log" -
```

`--write` selects again every `assets` window of the current registry that is
absent at the selection base and rewrites `records.json`. Without it, `verify.py` re-derives every recorded
window from the current registry and requires equality with `records.json`
(callee registration counts excepted, since they grow), every window confirmed
and every control rejected. The `callees registered` line of `verify.log` can
change for the same reason.

## Evidence

The verifier is the MIT verifier of
[RE-006-i3915-orderbook-window-revalidation](../RE-006-i3915-orderbook-window-revalidation/README.md)
(itself from RE-010-i3924-dispatch-window-revalidation) with `COMPONENT` set
to `assets`. Its checks 1 to 10 and its controls are unchanged: exact FDE
extent; target and probe digests; every differing byte inside a declared
four-byte field; equal instruction boundaries; every field the rel32 of a
direct branch or the disp32 of a memory operand; a kind that fits the
instruction and the destination class; recorded claims equal to the decode;
one address per probe symbol; import names equal to the dynamic symbol bound
at the slot; and a census of PC-relative operands that leave the window.

With the orderbook key set, 18 assets windows failed because their packets
record claims under other names. Change (d) reads them instead of skipping
them. Each meaning comes from the packet's own script:

| Key | Packets | Checked against |
|---|---|---|
| `relative_addend` | market-quantity-debug, trailing-retracement-debug | the qword `.rela.dyn` fills at the GOT destination |
| `pointee` | token-info-writers-dual | the same |
| `import` | annotation-pretty | the dynamic symbol of the GLOB_DAT slot |
| `slot` | spot-info-dual | the `.rela.dyn` entry at the destination, `[type, addend, name]` |
| `source`, `line`, `column` | annotation-pretty, token-info-pretty | the `core::panic::Location` at the destination: path tail, line, column |
| `line_column` | spot-info-dual | the Location's line and column |
| `resolved` | RE-007-risk-spot-meta-drop | the decoded destination: its `verify.py` sets `resolved` to the pinned destination, not to the GOT value as in other packets |

New controls change a recorded Location line, a Location file and an import
name. No field row has `line` or `column` without `source`. The only
probe-side key left unchecked is `filled_in_source` (9 rows).

Change (e), for the 24 windows added at `5de5e7f0fb`: one of them,
`node115-i3921-l1map-option-clear-2f0ed60`, failed with an unread key
`constant`. Its `rebuild_match.py` stores there the probe bytes at
symbol + addend + 4 of a PC32 row and null for code and external symbols.
Both of its rows are PLT32 calls with `constant: null`. A null `constant` now
states nothing and is accepted; a non-null one is still an unread key and
fails its window (control `recorded null constant set`, rejected).

## Results and limitations

`verify.log` holds the full output.

- 165 of 165 windows confirmed, 168,160 B. 3,542 declared fields (PLT32
  1,524, PC32 1,069, GOTPCREL 949) decode as their kinds. Destinations: FDE
  start 1,520, GOT slot holding an FDE start 899, `.data.rel.ro` 502,
  `.rodata` 448, PLT 95, imported GOT slot 48, `.data` 28, GOT slot holding a
  `.data` address 2.
- 11,514 bytes differ, all inside fields; all 153,992 bytes outside fields
  are equal. The 24 added windows hold 948 fields and 3,584 differing bytes;
  the three 14,543-byte `node115-alt-decode19-*` token-info decoders of
  RE-008-alt-token-info-decoders carry 238 fields each.
- 539 recorded claims equal the decode: `destination` 402, `relative_addend`
  42, `section` 28, `literal` 23, `expected` 19, Location 8, `resolved` 7,
  `slot` 5, `data` 2, `pointee` 2, `import` 1. The added windows record no
  further checked claims. 891 probe symbols each reach one address. Of 143
  fields on an imported GOT slot or PLT entry, the 69 that name a symbol name
  the one the target binds.
- 1,289 of 1,329 code destinations of declared fields are registered windows;
  37 distinct callees are not (`records.json`, `callees`).
- Controls: 978 corruptions, all rejected.

Check 10 (observation): the bodies hold 3,544 PC-relative operands that
leave their window; 3,538 carry a declared field. The other 6 are two direct
calls in each of the three 69-byte `node115-elf-px-access-*` windows of
RE-002-i3929-elf-price-access, which register no relocation rows. Their
registry `source_kind` says "placed PLT32" and their excerpt is
`linked-code.bin`, so those 6 displacements were linked at the #115
destination and compare raw; this packet does not re-run that placement.
Four declared fields are not counted as leaving operands: they are the two
self-recursive `call` fields at +0x3c and +0x241 of
`node115-i3919-perp-meta-clone-2469120` and of its copy
`node115-dcopy-520e5f0`, whose destination is the window start. No branch
leaves a window through a rel8.

Limitations: the classification relies on capstone's operand decode and does
not cover RIP-relative operands inside the window or absolute addresses.
Probe callees are not compared with target callees, 74 import fields name no
symbol, and the four windows of this lane are self-reviewed. No registry or
gate changes.

Next question: which of the 37 callees that compared assets windows reach but
no window covers (`records.json`, `callees.unregistered`) are assets code?
0x292a0c0 and 0x292a7c0, called from the spot and perp amount windows
0x22e5090 and 0x22e5380, come first.
