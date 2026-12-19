# RE-005: relocation fields and destinations of the 192 serialization windows

- Component: `serialization` (issue #3907). The identity gate stays false; this packet changes no
  window, owner or gate.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual
  addresses. The binary is read as data and never run.
- Reference: main `9ec5f3d02e` (2026-12-19T05:00Z), registry index SHA-256
  `5c150dd94f37822015cc9346e3da3effc7a875949d45017263c37690eb831473`. This is after
  [RE-005-node115-serialization-relocation-fields](../RE-005-node115-serialization-relocation-fields/README.md)
  filled the relocation fields of 80 windows from #115 and
  [RE-005-node115-serialization-vote-bindings](../RE-005-node115-serialization-vote-bindings/README.md)
  placed the three vote-tuple encoders.
- Question: in the compared serialization windows, is every byte that the rebuild takes from #115 a
  relocation field of the rebuilt code, does each such field sit on a PC-relative instruction operand
  of the recorded type, and do the destinations re-derive from the #115 bytes onto functions and data
  consistently?
- Claim status: observation for everything derived from the binary and the packet records. Which
  destinations are registered windows is a registry snapshot at the reference commit.

## Scope

The 192 windows of component `serialization` with no dependency attribution. They are exactly the
192 `owner=serialization` rows of the closed codec list in
[RE-005-node115-serialization-codec-closure](../RE-005-node115-serialization-codec-closure/inventory.tsv)
(101,429 bytes); `verify.py --snapshot` refuses to run if the two sets differ. Dependency windows
that carry `component: serialization` are excluded.

## Method

[verify.py](verify.py) works from the binary and [records.json](records.json). For each window it
takes the relocation rows of the rebuilt function from the window's `relocations` (7 windows), else
from its `prior_candidate` (155 windows, whose current source is placed or linked), else from the
window's own record in its evidence file (30 windows). Relocation sites that a packet resolved before
comparing are kept beside those rows under `placed_relocations`, `placed`, `sites` or `calls`, or as a
single `call_offset`; they count as rows. Then it:

1. Parses `.eh_frame` and requires each window to equal one FDE `[pc_begin, pc_begin + pc_range)`.
2. Decodes the target body linearly with capstone 5.0.7, requires the decode to cover the whole
   extent, and lists every rel32 branch field and every RIP-relative disp32 field.
3. Requires every row to sit on such a field, of a kind its type allows: PLT32 on a rel32 branch,
   PC32 on a RIP operand or branch, GOTPCREL on `mov`, `call` or `jmp` through `.got`. GOTPCREL is
   not relaxable, so #115 must still load from `.got` there. 210 rows from site lists carry no type
   and are only required to sit on a field.
4. Requires every PC-relative field whose target leaves the window to have a row.
5. Computes each destination from the #115 bytes (end of instruction plus displacement), resolves
   `.got` slots through their `.rela.dyn` entry (RELATIVE addend or GLOB_DAT import), and requires
   every `call` or `jmp` into `.text` to reach an FDE start.
6. Compares the destinations the packets recorded (`destination`, `target`, `target_va`,
   `predicted_va` or `callee`) with the re-derived ones, and re-reads recorded data and literal
   bytes, callee digests and sizes, target sizes and constant addresses from the binary.
7. Where the current source replaced a prior one (placed or linked), diffs the two rebuild excerpts
   and requires every changed byte to lie inside a row's four-byte field.
8. Requires each rebuild symbol to reach one address within a window, and each sysroot or C symbol
   (`core`, `alloc`, jemalloc, `malloc`, `memcpy`, `memcmp`, `_Unwind_Resume`) to reach one address in
   every window.
9. Runs seven corrupted controls: a row moved one byte off its field, a GOTPCREL row relabelled
   PLT32, a recorded destination shifted by 16, a row on the imm32 of an ordinary instruction, an
   extent one byte short, a placed byte outside every relocation field, and one flipped bit in a call
   displacement of the image. All are rejected.

## Results

| Check | Result |
| --- | ---: |
| Windows, bytes | 192, 101,429 |
| Extent equal to one FDE | 192 / 192 |
| Current rebuild equal to #115 | 186 (6 equal outside relocation fields) |
| Rows on a matching instruction field | 1,637 / 1,637 (PLT32 802, PC32 305, GOTPCREL 320, untyped 210) |
| PC-relative fields leaving a window without a row | 0 |
| Placed or linked windows: bytes changed from the prior rebuild | 4,525 bytes in 1,279 fields of 155 windows, all inside row fields |
| Recorded destinations re-derived | 770 / 770 |
| Recorded data or literal bytes | 20 / 20 |
| Recorded callee start, size and digest | 50 / 50 |
| Recorded target sizes, constant addresses | 21 / 21, 12 / 12 |
| References into `.text` (direct 811, through `.got` 404) | 1,215, all at FDE starts |
| Distinct function destinations | 333, of which 332 are registered windows |
| `.got` imports (GLOB_DAT) | 47 |
| PLT calls | 79, all to `0x63f0a50` (`_Unwind_Resume`) |
| References into `.rodata`, `.data.rel.ro` | 205, 91 (classified, not compared) |
| Rebuild symbols that reach two addresses in one window | 0 |
| Sysroot and C symbols, each at one address in every window | 21 |
| Corrupted controls rejected | 7 / 7 |

No check fails. Every byte the rebuilds take from #115 lies in a relocation field that the rebuilt
code has, on an operand of the recorded kind, so placement hides no code difference. This holds for
the 80 windows filled on 2026-12-19 and for the 75 windows placed or linked by earlier packets
(33 relocations-raw-equal-wave2, 25 cross-CGU placements, 5 CGU placements, 4 wave-6
consolidation, 3 residual placements, 3 vote bindings, 1 relocations-raw-equal, 1 wave-4
consolidation).

Other observations:

- The only function destination without a registered window is `0x57dbf80` (304 B, FDE
  `[0x57dbf80, 0x57dc0b0)`), reached by the call at `0x5824812` (PLT32 field at offset 675 of
  `0x5824570`, the decoder of vectors of 400-byte elements). [RE-005-node115-serialization-header-inline-address](../RE-005-node115-serialization-header-inline-address/README.md)
  compares that body equal outside relocation fields (268 / 268) and leaves it unregistered on
  purpose: it calls it supporting drop glue that earns no serialization window. It is outside the
  closed codec list, so it needs an owner from the component of its record type.
- In `0x4fb64c0` (`<(&MainObj, &SecondObj) as Encode>::encode::<SizeWriter>`) two rebuild symbols,
  `app::Header376::encode` and `app::Header376Niche::encode`, both reach `0x58292c0`. #115 has one
  callee where the rebuild has two functions. The comparison of `0x4fb64c0` is unaffected, but the
  rebuild's call graph differs unless the two bodies are identical and merged; the owning packet
  (RE-005-i3907-serialization-size-encoders-wave1) does not say which.
- In `0x2e466b0` two rebuild literals (`anon.*.1.llvm.*`) resolve to one 16-byte constant at
  `0x451270`, as constant merging produces.
- Capstone 5.0.7 reports `disp_size` 2 for the RIP operand of `shufpd` (in `0x5821940`, `0x5821aa0`
  and `0x5aac7c0`). `verify.py` locates the disp32 by `disp_offset` and checks it against the decoded
  displacement.

## Limits

- The 155 placed or linked windows take their field values from #115. This packet shows those values
  sit in relocation fields and reach destinations of the right kind; it does not show that a link of
  the rebuild resolves to the same addresses.
- A registered window at a destination shows that the callee was compared, not that its rebuild is
  the symbol the caller's relocation names. Packets record callee symbols in different forms, so
  that join is not checked here.
- The 205 `.rodata` and 91 `.data.rel.ro` references (jump tables, panic `Location`s, strings,
  vtables) are classified but their contents are not compared with the rebuild, except the 20 rows
  that record bytes.
- Unwind and LSDA records are not examined here.
- `records.json` freezes the rows at the reference commit. Default mode re-derives every field from
  the binary and those rows, and re-diffs the rebuild excerpts while their files keep the recorded
  digests; `--snapshot` rebuilds the file from the live registry and must be rerun after windows
  change.

Next: compare the data that the 296 `.rodata` and `.data.rel.ro` references reach (jump-table entries
as offsets into their function, `Location` file, line and column, vtable slots) with the rebuild's
object data, one packet at a time; settle whether the two `Header376` encoders behind `0x58292c0`
are one merged body in the rebuild.

## Reproduce

```sh
python3 -B research/work-items/RE-005-node115-serialization-relocation-audit/verify.py
python3 -B research/work-items/RE-005-node115-serialization-relocation-audit/verify.py --snapshot
python3 -m unittest tests.test_serialization_relocation_audit_115
```

Needs Python 3 with capstone 5.0.7. Default mode reads the binary, `records.json` and, when present,
the cited rebuild excerpts; `--snapshot` also reads the byte-window registry and the cited packet
files. [offline.log](offline.log) holds the output of both modes at the reference commit.
