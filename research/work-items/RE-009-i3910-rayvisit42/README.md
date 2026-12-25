# RE-009 #3910 · Checkpoint field visitor placements

**31 complete visitor bodies match without masks.** The remaining ten match
outside 26 retained PC32 fields. All 41 compiler FDEs agree, including the
call-frame programs. The proposed windows retain the ABCI owner and IDs.
The measured raw agreement rises from 6,976 to 7,568 of 7,672 code bytes.

The only target is Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The cohort is the 41 normalized RE-002 field visitors reached by the
[checkpoint dispatch study](../RE-009-i3910-rayon41/), against
`6c8e49ef0dc774a5656a14251c907e4bd627f446`. The complete original
records are in [previous.json](previous.json). This is a static, retrospective
test. No captured code ran. No milestone or whole-component gate changes.

## What was predicted

[build.sh](build.sh) compiles the existing independent Rust
[visitor model](../RE-002-node115-elf-root-visitors/visitors.rs) twice.
The two ET_REL objects are identical. [capture.py](capture.py) extracts all
212 STT_FUNC bodies, storing only the 31 layouts used here in
[sections.json](sections.json). It checks the zero operand slots, symbol
classes and the size and alignment in the compiler's read-only descriptors.
These anonymous layouts were originally inferred with access to #115.
The scope fixes addresses, lengths, model numbers and slot/nested labels.
This test asks which **operand values** those existing layouts can predict.

[view.py](view.py) overwrites all 41 FDEs in memory before the searches.
It rejects every directed read of their code. Two fills, 00 and cc,
must produce identical [forecast.json](forecast.json), frozen at
`dbb23559ec74f151c10e42d73321e957c51880c7d60344eb259d274e669facb1`.
The solver has no input from the earlier visitors' resolved operands,
the nested child ledger, historical code hashes or the later comparison.
The old slot labels and some nested relationships were known during
investigation. The frozen predictions include failures at both the repeated
pvs field and the last pt field. The controls establish reproducibility
with the windows withheld, without implying discovery from a fresh binary.

* The 22 helper bodies are located from the existing
  [group compiler models](../RE-002-node115-elf-root-groups/) by exact
  length and bytes outside their own recorded relocations. Each tests
  its arity near the entry. Disjoint callers at 0x153e250, 0x2457110
  and 0x35c40d0 select nearby runs of helper FDEs. The child count
  comes from the independent Rust array. The regional inference fits
  625 of 626 exterior near calls below 0x4a00000. The real counterexample
  at 0x262f853 calls 0x41adc70. Thus locality is a heuristic. All 41
  predicted PLT32 destinations pass the final byte test.
* RELATIVE addends at descriptor +24/+32 must land on FDE starts. The
  size and alignment words are unrelocated. A 40-byte stride and the
  compiler's distinct field identities give candidate series. An exterior
  census of REX.W RIP-relative LEAs ranks series with few other users.
  This assumes local ordering of newly materialized tables. Reuse and
  aliases can break the ordering. Absence of a LEA establishes no global
  absence of users.
* Disjoint parent and map destructors share nontrivial direct calls.
  For instance, 0x277c260 and 0x2930f20 both call 0x2484180 and
  0x24b0c20. Their equal-size neighbors 0x277d390 and 0x29315e0
  instead call 0x2483f20 and 0x24b2000. That separates the two 72-byte
  map wrappers even though their Rust layouts coincide. Two exterior
  six-field visitors independently show which positions reuse the same
  primitive and map descriptors.
* [predict.py](predict.py) makes one selection per compiler field,
  including tentative exterior analogies under `sparse`. Each rel32 uses
  S + A − P with A = −4. [verify.py](verify.py) compares all independently
  placed bytes before admitting any window. No matched subset of a
  failed prediction is assumed valid solely from that comparison.

## First result and retained uncertainty

The [first experiment](first.log) predicted 119/139 descriptor operands
and 41/41 helpers, with 7,637 raw equal bytes. It missed 20 descriptor
fields. The 31 wholly correct bodies contain 5,618 bytes and 135 fields.
[First-pass details](first.json) are replayed alongside the stricter
[final comparison](comparison.json). Failed guesses are never copied into
[placed.bin](placed.bin), and the observed values never repair a guess.

After the first comparison, [partials.py](partials.py) checks which
already-predicted fields have independent support inside the ten misses.
All ten helpers stand. Nine descriptors also pass. Three unique runs
without exterior LEAs select four distinct widths at 0x3d29410, the
48-byte suffix at 0x430a160 and the first two fields at 0x44f3030.
The repeated 8-byte roles preceding the 48-byte suffix remain open.
At 0x3d1ebc0 an exterior user at 0x3d25f00 uniquely pairs the 16-byte
receiver for 0x46f4560 with its scalar child. The latter's 0x141b3b0
thunk jumps to the 0x141a020 constructor through a RELATIVE slot, and
its visitor is 0x141b3c0. Removing each of the nine witnesses breaks the
corresponding check. Six additional correct guesses in failed rows remain
masked because their order or identity depended on an uncertain sibling.

| FDE | Unresolved 4-byte PC32 offsets | Limit |
| --- | --- | --- |
| 0x35c31a0 | 0xf | Repeated primitive alias |
| 0x3d1ebc0 | 0x2b, 0x3c, 0x51 | Auction price, option and asset types |
| 0x3d26420 | 0x12, 0x27, 0x3c, 0x51, 0x74 | Three maps and two ambiguous scalar aliases |
| 0x3d29410 | 0x6f | Reused scalar after a unique four-entry run |
| 0x3d38b00 | 0x13, 0x24 | Competing scheduled-cancel layouts |
| 0x3d39030 | 0x16, 0x39, 0x4a, 0x5f | Scalar roles and a nonunique byte field |
| 0x430a160 | 0x16, 0x2b, 0x40 | Three eight-byte fields |
| 0x44e7560 | 0x16, 0x51, 0x66 | Reused scalar aliases |
| 0x44f3030 | 0x3c, 0x51 | Trailing scalar pair |
| 0x46f5490 | 0xf, 0x24 | Two matching-looking tag families |

The proposal uses 154 of 180 fields. Each of the 26 residual operands
retains the unchanged compiler bytes and its complete earlier relocation
dictionary. The ordinary registry comparator agrees outside these 104
bytes. The controls reject a change in each accepted operand, 5,618
single-byte mutations and 4,320 field-bit changes in exact windows,
as well as missing disjoint helper, descriptor and destructor witnesses.

## Reproduce

From the repository root with Python 3.12 and Capstone 5.0.7, use the
retained compiler evidence or run the two Linux Rust 1.95.0 builds as well.

```sh
p=research/work-items/RE-009-i3910-rayvisit42
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/predict.py"
python3 -B "$p/verify.py"
bash "$p/build.sh" work/rayvisit42-check
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Linux output](linux.log), [forecast log](freeze.log) and the
[local replay](replay.log) include the misses and final hashes. A fresh
`--propose` path supplied to verify.py exports a candidate file without
editing the registry. The tests neither resolve the residual descriptors
nor prove all dynamic dispatch or the full checkpoint algorithm.
