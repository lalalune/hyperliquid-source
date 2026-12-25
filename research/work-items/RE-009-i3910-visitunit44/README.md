# RE-009 #3910 · Five typed checkpoint visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independently authored Rust object builds only.
The five bodies are existing ABCI windows on the Storage checkpoint path.
They retain their IDs, ownership, extents, target digests and complete earlier candidates.

## Result

Offsets in this table are decimal offsets of four-byte PC32 fields from the FDE start.
Only the eleven fields still masked in `RE-009-i3910-rayvisit42` are shown.
`comparison.json` reports all nineteen compiler operands and their earlier guesses.

| #115 FDE | Receiver | Prior raw | New raw | Newly placed operand → descriptor |
|---|---|---:|---:|---|
| 0x35c31a0 | pvs | 90/94 | 94/94 | +15 → 0x6465368 |
| 0x430a160 | reserve accumulator | 178/190 | 190/190 | +22 → 0x6484e70, +43 → 0x6484e98, +64 → 0x6482800 |
| 0x44e7560 | default Hip3 limits | 261/273 | 273/273 | +22 → 0x648cb38, +81 → 0x648cb88, +102 → 0x6488138 |
| 0x44f3030 | hil | 182/190 | 190/190 | +60 → 0x648c8a0, +81 → 0x6488138 |
| 0x46f5490 | UsdcNtl wrapper | 93/101 | 101/101 | +15 → 0x64828c8, +36 → 0x6484b28 |

Raw comparison rose from **804/848 to 848/848**. The earlier mask qualified
804/804 non-relocation bytes and set aside 44 bytes. The five new comparisons
have no masks. All five compiler function ranges, CIE bytes and full CFA programs
agree with the target. None has a personality, LSDA or exception type table.
This comparison resolves unwind record pointers by content. It adds no independent
unwind, helper, table, data or component credit.

## What was withheld

This is a **retrospective** identification. Prior rayvisit42 scoring had exposed
these operands. Earlier fieldtypes43 and emptyorder43 work had also examined
related visitors and physical aliases. The address hypotheses and source model
can reflect that knowledge. The redaction prevents the placement algorithm from
reading the answers in its input. It cannot provide a prospectively blind trial.

`blind.py` authenticates the ELF, parses section and FDE extents, and erases all
five complete code ranges before any disassembly or cross-reference scan.
It also removes 0x2600ae0 and 0x2600b50, their FDEs and those of the five subjects,
and fills the raw unwind, unwind index and exception sections. Incoming references
remain visible. `forecast.py` reproduces the same plan and exterior proof with
0x00 and 0xcc fills. `FREEZE.sha256` pins both and the code, compiler records and
log that produced them before the comparison in this packet. `verify.py` opens
the prior rows and scores these five only after reproducing the plan. The
additional confirmation checks in `secondary_checks` were written after reveal
and do not choose any destination.

## Type and placement evidence

* `wire.py` follows 23 indexed Serde arms, checks duplicate-key diagnostics and
  payload calls, and checks named writer offsets. Its disassembler reuses the
  fieldtypes43 decoder diagnostics and writer walk on the new redacted image.
  The two visible launcher paths at 0x2b7f5b0 and 0x54423c0 lead through
  separate tables to the same visitors. The reserve map goes through
  0x430a330 → 0x3c69bc0. `exterior.json` records the instruction witnesses,
  data references, scalar users, typed sibling checks and resolved method pairs.
* `types.rs` models the five callers with ordinary Rust layout and the earlier
  licensed `RE-002-node115-elf-root-groups/groups.rs` implementation. Opaque leaf
  declarations keep unproved implementations out of the model. The quantities
  and risk families are built separately, each with one code generation unit.
  This models possible table reuse within each family. The original compiler
  partition is unknown. The compiler's layout constants give 16, 72, 48 and
  40 bytes for the four outer receivers. Getter relocations identify the actual
  table sections for each type, including equal-method descriptors. The caller
  relocations must reference the same symbols. All five unlinked bodies, field
  positions, kinds, addends and frame projections agree with the preceding
  unlinked Rust models. Only compiler-recorded PC32 and PLT32 operands change
  in `placed.bin`, using S + A − P and A = −4. The helper for each arity has
  a unique exterior FDE of the same length and shape outside its own recorded
  operands. This is a helper locator only.
* The descriptor census considers 40-byte records in .data.rel.ro with two
  different FDE method starts, valid size/alignment and compatible relative
  relocations. It finds 2,487 candidates, 62 with no remaining in-FDE RIP LEA
  of the scanned form. A gap means absence under this scan. Other addressing
  modes and indirect references can exist. Every LEA used as a witness is
  checked at a decoded instruction boundary. Descriptor adjacency and local
  reuse are inferences checked against the five raw bodies.
* **pvs.** 0x31a1270 reads two `UsdcNtl` values in both map and sequence
  paths. The writer 0x5b065e0 sources mptc at +0 and ptc at +8. BolePool.mbs
  uses the same newtype reader at 0x2f59a60. Its writer sources +0x140 and
  dispatches unsigned MessagePack. The +0x140 visitor reference at 0x37146b0
  and another at 0x3714480 both use 0x6465368, between the descriptors used by
  0x35c3050 and 0x35c3f90. The shared first method 0x46f5490 alone would
  leave several physical copies possible.
* **Reserve.** 0x3127230 distinguishes a usize, `Ntl`, f64 and EMA. The
  writer 0x58de770 gives +48, +56, +64 and +0. Only one exterior gap has
  widths 8, 8, 48 with aligned consecutive descriptors. Its flanks are
  0x430a090 and 0x430a220. The first record has both method thunks of the
  Spot map key. The second dispatches to the exterior plain quantity 0x46f5500.
  The third sees a 48-byte EMA, including the shared first two float fields.
  The preceding visitor independently gives the local f64 table 0x6482800.
* **Limits and hil.** 0x30dc610 reads four u64 values, a nonzero u64, then
  usize. 0x30b6530 reads a one-byte mode, optional duration, f64 and usize.
  The disjoint Bridge2 field last_pruned_deposit_block_number at +0x1d0
  supplies 0x648cb38. Hip3State.n_reserve_deployments_used at +0 supplies
  0x6488138 via the fully placed 235-byte sibling 0x44e66c0. The two records
  have identical methods. The unique unreferenced nonzero descriptor sits
  between the last Bridge2 table and the one used by 0x3b84b90. Across the
  exterior callers from 0x44e7090 through 0x44f3140 the scanned scalar users
  select these two records and a single float table 0x648c8a0. Hip3 paths
  reach the same float and count via separate branches. The consecutive
  unreferenced 1-byte and 16-byte records precede the next named caller.
* **Quantity.** Three disjoint visitors close the fourth cell below. BolePool
  identifies pma at +0x128 as signed `UsdcNtli` and mbs at +0x140 as
  unsigned `UsdcNtl`. Their newtype readers, writer integer classes and
  paired children distinguish the units. The typed compiler relocations reuse
  the amount symbol by signedness and the zero-sized marker by unit.
  0x391b7f0 reaches both an exterior same-unit wrapper and the withheld one.
  Two more 101-byte exterior callers at 0x4305d40 and 0x4305db0 validate
  the two unsigned combinations. The paired 0x3f7a840 and 0x3f7a8b0 use
  ascending markers, while 0x4305d40 and 0x4305db0 use descending ones.
  A sort by function and table address would fail.

| Quantity role | Visitor | Amount table | Marker table |
|---|---|---|---|
| Plain unsigned | 0x46f5500 | 0x64828c8 | 0x6484b00 |
| Plain signed | 0x4715390 | 0x6484d08 | 0x6484b00 |
| USDC signed | 0x47126a0 | 0x6484d08 | 0x6484b28 |
| USDC unsigned, predicted | 0x46f5490 | 0x64828c8 | 0x6484b28 |

`Ntl` is the three-byte newtype name passed for order_ntl, whereas pvs and
mbs use seven-byte `UsdcNtl`. The local wire projection in
`src/node115-abci/src/state/state_trackers.rs` names the former UsdcNtl.
The usize fields also share a 64-bit wire width with u64 on this target.
These distinctions matter for trait object identity. This packet leaves
production source unchanged. The generic quantity, marker names, duration
wrapper, date internals and enum spellings are reconstruction choices.
The extra post-comparison checks confirm e/x/d tags, the optional duration
discriminant, f64 conversion, unsigned amount writers and EMA reader edges.
They do not prove the original source declarations or all runtime semantics.

## Controls and replay

The old comparisons remain pinned. Three earlier predictions for the eleven
unresolved fields happened to be right, eight were wrong. The verifier rejects
all five earlier full guesses, eleven individual alternative placements,
ten corruptions of exterior evidence, 848 single-byte changes and 608
individual operand-bit changes. It denies reads of all seven omitted bodies.
The library build control produces a GOTPCREL call and one extra byte in
each of nine models. `objects.json` retains these measurements.

Run from the repository root with Python 3.12 and Capstone 5.0.7. The build
also uses the installed x86_64-unknown-linux-gnu Rust 1.95.0, LLVM 22.1.2.
No captured or compiled program is run. The two fresh Linux builds reproduced
the same four objects. See `build.log`, `linux.log`, `forecast.log` and
`replay.log`.

```sh
set -eu
p=research/work-items/RE-009-i3910-visitunit44
work=$(mktemp -d)
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
bash "$p/build.sh" "$work/one" > "$work/one.log"
bash "$p/build.sh" "$work/two" > "$work/two.log"
cmp "$work/one.log" "$p/build.log"
cmp "$work/one.log" "$work/two.log"
for name in amounts risk amounts-lib risk-lib; do
    cmp "$work/one/$name.o" "$work/two/$name.o"
done
python3 -B "$p/forecast.py" > "$work/forecast.log"
cmp "$p/forecast.log" "$work/forecast.log"
python3 -B "$p/verify.py" --propose "$work/replacements.json" > "$work/replay.log"
cmp "$p/replay.log" "$work/replay.log"
sha256sum "$work/replacements.json"
```

`previous.json` contains exactly these five rows sorted by start from
`research/byte-windows/fp-abci.json` at
`c295616751a1ad74f1c2441cd8f9eb0902e19035`. Passing
`--registry research/byte-windows/fp-abci.json` to `verify.py` additionally
requires the live subset to equal the old rows or the proposed rows.
The sidecar carries each complete predecessor in `prior_candidate`. Its
SHA-256 is `46b889bc1e6ca6da8c4427d7bced644e453cedbbf83ebe9242a5330efd58182f`.
This bounds a code placement result. It does not certify a linked module,
an end-to-end native checkpoint or node equivalence.
