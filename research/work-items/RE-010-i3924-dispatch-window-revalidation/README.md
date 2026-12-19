# RE-010 #3924: Do the action-dispatch windows registered on 2026-12-18 hold up when re-derived from the #115 bytes?

- Component ID: `action-dispatch` (issue #3924, task RE-010), identity gate.
  The issue closes the gate only after an independent review with
  reproducible commands. This packet re-derives the comparison of the 82
  `action-dispatch` windows (48,080 B, 29 packets) that were missing from
  the registry at `62701879d0` (main on 2026-12-18 01:30 UTC) and present
  at `77f62e5459`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: review base
  `77f62e5459b6989bf37c4b861b6cddb71f7d6c6f`, selection base
  `62701879d07a6c743cd0538ec0da4eb49dbec58e`. The probe bytes are the
  committed excerpts that the registry names. Nothing was rebuilt.
- Claim status: observation. `verify.py` reads the ELF and, for each
  window, the registry entry (extent, digests, excerpt, relocation list) and
  the per-field records it points to, all as committed at the review base
  (read from git history, so later registry edits do not change the
  result). It does not read the registry's
  comparison results or the packets' difference offsets and verdicts. It uses
  `tools/x86_115.py` to load the image and read FDE extents and `.rela.dyn`,
  parses `.rela.plt`, `.dynsym` and `.dynstr` itself, and decodes with
  capstone 5.0.7.
- Scope included: the 82 windows listed in [records.json](records.json).
- Scope excluded: whether each probe callee is the same function as the
  target callee (no probe ELF is committed; only symbol consistency inside a
  window and import names are checked), the data behind PC32 fields that
  record no bytes (61 of 79), CIE and CFA, and whether the committed source
  still builds the probe bytes.

## Reproduce

From the repository root of a full (not shallow) clone, with Python 3, git
and capstone. The node binary is read as bytes and never executed. About 8 s.

```sh
p=research/work-items/RE-010-i3924-dispatch-window-revalidation
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff "$p/verify.log" -
```

The default mode reads the registry, the excerpts and the relocation records
at the review base with `git show`, re-derives every record, including the
callee registration counts at that commit, and requires equality with
`records.json`. `--write` selects the windows present at the review base and
absent at the selection base and rewrites `records.json` (it rewrites the
same bytes). `--current` re-derives the same 82 windows from the working-tree
registry and its files and prints the summary without comparing it with
`records.json`.

The first version of this packet read the working-tree registry. Commit
`84bae5372e` (RE-001 #11355, 2026-12-19 05:19 UTC) then re-sourced three
of these windows to new excerpts (`placed-differing.bin`,
`placed-strict.bin`), and the default mode failed on main with
`records.json differs from the re-derived records` (review finding on
`94c21dc5ae`). At main `4d6d4d4bf8`, `verify.py --current` exits 0: 82 of
82 windows confirmed, all 45,656 bytes outside fields equal, all 548
controls rejected, and 2,075 differing bytes instead of 2,098, because
`node115-dcopy-2d55d30`, `node115-xcopy-43be790` and
`node115-xcopy-564c870` now differ in 22, 8 and 7 field bytes instead of
38, 12 and 10 (the `RE-001-node115-exact-copy-registration` row below then
reads 49).

## Evidence

For each window, `verify.py` checks:

1. `[start, end)` is an exact `.eh_frame` FDE.
2. The target bytes and the probe excerpt hash to `target_body_sha256` and
   `source.body_sha256`.
3. Every byte that differs lies inside a declared four-byte field.
4. Capstone decodes the target and the probe linearly to the window end, with
   the same instruction boundaries.
5. Every field is the rel32 of a direct branch or the disp32 of a memory
   operand of its instruction, and its target bytes equal that displacement.
6. The kind fits the instruction and the destination. PLT32 must be a direct
   branch to an FDE start or a PLT entry. GOTPCREL must be a RIP-relative
   operand on a `.got` slot that `.rela.dyn` fills; a RELATIVE value in
   `.text` must be an FDE start. PC32 must be a RIP-relative operand on
   an FDE start or a data section.
7. Every recorded destination (`target_va`, `destination`,
   `target_destination`), filled qword (`got_target_va`, `got_function`),
   callee (`target_callee`, with `target_size` and `target_sha256` against the
   callee's FDE) and data constant (`data`, `target_data`) equals the decoded
   value.
8. Fields that name the same probe symbol decode to one symbol address: the
   GOT value for GOT fields, otherwise the destination minus the addend and
   the bytes between field and instruction end.
9. A field on an import (GLOB_DAT slot, or a PLT entry through its JUMP_SLOT)
   names the dynamic symbol that the slot binds.

Code destinations, direct or through a RELATIVE slot, are then looked up
among the registered windows of every component at the review base.
The table gives the figures at the review base.

| Packet | Windows | Starts | Bytes | Fields | Differing | Claims | Imports |
|---|---:|---|---:|---:|---:|---:|---:|
| RE-010-node115-evm-action-product | 3 | 0x15511c0 0x29b07e0 0x4f0dfb0 | 1,421 | 7 | 28 | 0 | 0 |
| RE-010-node115-cancel-oid-conversion | 2 | 0x231c580 0x5b2fa90 | 619 | 12 | 42 | 0 | 2 |
| RE-010-node115-spot-token-spec | 2 | 0x25d5bb0 0x50bb890 | 744 | 10 | 40 | 0 | 2 |
| RE-010-node115-liquidation-drop | 2 | 0x25fa400 0x51c5e50 | 260 | 10 | 39 | 0 | 2 |
| RE-001-node115-exact-copy-registration | 4 | 0x282de90 0x2d55d30 0x43be790 0x564c870 | 2,760 | 19 | 72 | 0 | 0 |
| RE-010-node115-outcome-deploy-processors | 3 | 0x283c2d0 0x4fe9d90 0x4fea170 | 2,838 | 28 | 108 | 0 | 0 |
| RE-010-node115-deposit-vote-entry | 3 | 0x283cc50 0x5869820 0x5869b50 | 2,436 | 9 | 31 | 0 | 0 |
| RE-010-node115-sub-spot-processors | 3 | 0x2c032c0 0x54f3230 0x54f34a0 | 1,848 | 15 | 55 | 0 | 0 |
| RE-010-node115-cancel-batches | 6 | 0x2c2c470 0x2c2f7d0 0x55687e0 0x5568930 0x556f2c0 0x556f420 | 2,022 | 30 | 98 | 0 | 0 |
| RE-010-node115-deploy-admission | 2 | 0x2c4e2c0 0x55ba3c0 | 1,300 | 6 | 21 | 0 | 0 |
| RE-010-node115-dispatch-spot-pairs | 3 | 0x2c56940 0x55cae20 0x55caf60 | 924 | 12 | 46 | 0 | 0 |
| RE-010-node115-spot-deploy-optional | 3 | 0x2c56db0 0x55cb700 0x55cb9e0 | 2,169 | 30 | 103 | 0 | 6 |
| RE-010-node115-hip3-transfer-processors | 3 | 0x2c675a0 0x55e7850 0x55e7a80 | 1,650 | 18 | 61 | 0 | 3 |
| RE-010-node115-link-membership | 3 | 0x2c78640 0x5611a20 0x5611bd0 | 1,275 | 24 | 86 | 0 | 3 |
| RE-001-node115-residual-spot-product | 1 | 0x2ccddc0 | 1,127 | 3 | 12 | 0 | 0 |
| RE-010-node115-approve-agent-entry | 3 | 0x2cf0c40 0x532ef40 0x532f3a0 | 3,330 | 42 | 164 | 99 | 0 |
| RE-001-node115-l1-direct-link | 1 | 0x2cfe960 | 704 | 8 | 31 | 0 | 1 |
| RE-010-node115-reassess-central | 1 | 0x2d55bf0 | 314 | 10 | 38 | 0 | 2 |
| RE-010-node115-link-request | 1 | 0x469fa60 | 1,069 | 18 | 71 | 0 | 2 |
| RE-010-node115-nested-group-selection | 14 | 0x4d90ba0 0x4d90d40 0x50d6980 to 0x50d79d0 (12) | 5,292 | 98 | 332 | 98 | 12 |
| RE-010-node115-reassess-rows | 1 | 0x4dbfd70 | 275 | 9 | 30 | 0 | 2 |
| RE-001-node115-state-reply-fields | 5 | 0x4e0bee0 0x4e0c110 0x4e0c9c0 0x4e0d7a0 0x4e0db30 | 1,301 | 28 | 89 | 0 | 0 |
| RE-001-node115-success-data-fields | 4 | 0x4e0e2d0 0x4e0eeb0 0x4e0f970 0x4e0fa80 | 896 | 16 | 50 | 0 | 0 |
| RE-010-i3924-delayed-action-rmp-serialize | 1 | 0x4e0f640 | 717 | 10 | 30 | 0 | 0 |
| RE-010-node115-recording-key-pair | 2 | 0x4e0fd10 0x4e10080 | 1,746 | 60 | 183 | 60 | 0 |
| RE-010-i3924-event-unwind | 1 | 0x51b6c20 | 48 | 2 | 6 | 0 | 0 |
| RE-010-node115-link-admission-pair | 2 | 0x54f56c0 0x552bfd0 | 4,412 | 34 | 109 | 42 | 8 |
| RE-010-node115-reference-admission-pair | 2 | 0x552f980 0x55412f0 | 4,152 | 30 | 98 | 36 | 6 |
| RE-010-node115-recording-endpoints | 1 | 0x557dbc0 | 431 | 8 | 25 | 22 | 1 |

Claims are the recorded per-field values of check 7. Imports are the fields
check 9 names against a dynamic symbol.

The first version of check 7 compared `got_target_va` and `target_callee`
only with a GOT value. That flagged five windows wrongly. In
`0x54f56c0`, `0x552bfd0`, `0x552f980` and `0x55412f0`, `got_target_va` sits
on a PC32 `lea` of a Location record in `.data.rel.ro` and names the
RELATIVE value of its first qword (`0x449ca9`). In `0x557dbc0`,
`target_callee` of a direct `call 0x451e890` is the call destination itself.
The check now reads the filled qword at any destination, and takes the
callee from the branch or from the slot.

## Controls

Each window is derived again with one input corrupted. A corrupted window
must fail. All 548 runs fail.

| Control | Windows | First failing check |
|---|---:|---|
| One probe byte outside every field flipped, digest updated | 82 | 3 |
| First field moved by one byte | 82 | 3 (81), 5 (1) |
| First field kind swapped (PLT32 and GOTPCREL exchanged, PC32 to GOTPCREL) | 82 | 6 |
| Extra field over an instruction start | 82 | 5 |
| Window one byte short, digests updated | 82 | 1 |
| First recorded destination plus 0x10 | 24 | 7 |
| First recorded filled qword or callee plus 0x10 | 8 | 7 |
| First recorded data byte changed | 3 | 7 |
| Probe symbol of a field with another destination copied to a later field | 67 | 8 (64), 9 (3) |
| Probe symbol of an import renamed | 36 | 9 |

## Results and limitations

- 82 of 82 windows confirmed, 48,080 B. 606 fields: PLT32 322, GOTPCREL
  205, PC32 79. At the review base 2,098 bytes differ, all inside fields
  (2,075 with the excerpts re-sourced on main, see Reproduce). All 45,656
  bytes outside fields are equal in both.
- Every field is the rel32 or disp32 of its instruction, and every kind fits.
  PLT32 reaches 288 FDE starts and 34 PLT entries. GOTPCREL reads filled
  slots: 181 hold FDE starts, 4 hold `.data` addresses, 20 are imports. PC32
  reaches `.rodata` (64) and `.data.rel.ro` (15).
- All 357 recorded per-field claims equal the decoded values.
- 442 named probe symbols decode to one address each within their windows.
  52 import fields name the symbol their slot binds. Two import fields carry
  no symbol.
- 329 of 383 code destinations are registered windows. These 41 distinct
  callees are not registered at `77f62e5459`: 0x22ebeb0 0x231aec0 0x231d1c0
  0x231eb90 0x231f240 0x2c00460 0x2c00e90 0x2c3adf0 0x2c51f20 0x2c53850
  0x2c59960 0x2c75620 0x3be5790 0x3c09c90 0x4308890 0x446ad60 0x44b7020
  0x44d6400 0x469fe90 0x46dbba0 0x523f7f0 0x523ff20 0x52564e0 0x5256bd0
  0x5482ec0 0x54cd990 0x54ce5a0 0x54ec710 0x54eca90 0x54ee070 0x54ee690
  0x558c4f0 0x558e680 0x55c19f0 0x55c1f80 0x55c4cc0 0x55c5530 0x55cfe90
  0x55d1ff0 0x560b9f0 0x560c770.
- No divergence was found, so no window or registry entry changes. This
  confirms the target side of every field. It does not show that a probe
  callee is the target callee beyond the import names. No progress gate is
  requested.
- Next question: apply the same checks to the action-dispatch windows
  registered before `62701879d0`, and take the unregistered callees above
  to their owners.
