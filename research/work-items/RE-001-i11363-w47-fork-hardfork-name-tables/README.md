# RE-001 #11363 / #3929: reth fork hardfork-name data tables

Component: HyperEVM dependency/fork integration. Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Authored independently under MIT; no external source dependencies or Cargo graph.
Base checkout: `e3ed8c95b90e67af19e55b02dc5632b4a04da752`.
All work is static; neither captured code nor compiled probes are executed.
No acceptance gate or registry change is requested.

## Question and result

Can a Rust enum-to-name implementation reconstruct the previously observed but
uncompared 25-entry lookup data consumed by the reth fork's hardfork insertion?
Yes, for the selected tables and their strings. Two sequential Rust builds emit
identical objects. The compiler creates the tables from the match expression in
`model.rs`; the probe contains no target addresses, raw tables, or machine code.

| Selected target window (ELF VA) | Size | Comparison |
| --- | ---: | --- |
| `.rodata` `0x940c50..0x940d18` | 200 | 25 u64 lengths; all bytes raw-equal, no relocations |
| `.data.rel.ro` `0x64be9c8..0x64bea90` | 200 | 25 absolute pointer slots; all 25 relocation destinations match |
| 25 separately addressed name strings | 189 | All bytes raw-equal; no overlapping bytes counted twice |
| **Total selected data extent** | **589** | **389 non-pointer bytes raw-equal; 200 pointer bytes relocation-qualified** |

The pointer storage also matches raw (200 zero bytes in each file). This is not
semantic pointer equality: the object has 25 `R_X86_64_64` relocations and the
captured ELF has 25 `R_X86_64_RELATIVE` relocations. For each row, replay reads
the compiler symbol's section/value and addend, compares its length-bounded
string to the target relocation addend, and records both relocation records.
No byte masks, target-address patching, or synthetic linked object are used.
There are no unexplained mismatches in the selected successful data comparison.

The default PIC probe is retained as a negative result: it emits a **100-byte**
relative-offset pointer table, rather than the target's 200-byte absolute-pointer
table. Its exact relocations, extent and hash are retained in `measurements.json`.
No aligned-byte comparison is credited to unequal extents. Choosing
`-C relocation-model=static` supplies the matching data representation, but
**does not establish the production node's relocation-model setting**. The
probe's `.text` differs; this packet claims no new function identity.

## Evidence and attribution

Prior leads: [fork behavior packet](../RE-002-i3929-zforks-behavior-emulation/README.md)
identified these tables and 25 variants; [fee-history packet](../RE-011-node115-fee-history-base-fee-params/README.md)
identified the separate lookup copy at `0x63f5e08` / `0x45a5d0` and explicitly
claimed no byte comparison. Neither packet is executed or modified here.
The authenticated seed catalogue contains zero candidate items.
Latest-main inspection at `2f595b75da23335a110a9ba310425353710f28f2` found the new
reth-chainspec insertion-order proof, which also cites these tables but does not
compile/compare them. `main-review.txt` retains the query and identity check.
The current checkout is preserved without merge, rebase or branch changes.

Replay independently verifies the FDE `0x5bd51a0..0x5bd5668`, decodes its full
body from the FDE start, and finds four RIP-relative references to the selected
tables. At `0x5bd51d5` and `0x5bd51e0` it takes the length and pointer bases;
`0x5bd53fb` and `0x5bd5402` repeat those references. The Location loaded at
`0x5bd5638` is `0x64be9b0`, whose real relocation resolves the embedded path
`z_forks/reth-ethereum-forks/src/hardforks/mod.rs`, line 150, column 20.
That is an artifact-embedded path, not an accessed filesystem path.

Observation: these tables are consumed inside a function with that fork Location.
Inference: the prior name `ChainHardforks::insert` describes this consumer.
The table/string allocations may be shared with public dependency code; this
proves fork consumption, not exclusive defining-crate ownership or a private
source revision. The separate generic table copy is not counted here.

The 25-entry target windows follow the previously established enum inventory
(Frontier through Amsterdam, including Bpo1–Bpo5), and match the complete
compiler-generated table extents. They are not stripped-ELF symbol boundaries.
Every row's index, spelling, length, source section, source offset, relocation,
target VA, target file offset and bytes is recorded in `measurements.json`.
No claims are made about invalid enum discriminants 25–255 or adjacent data.

## Reproduce

From the repository root in the authorized Linux checkout:

```sh
python3 -B research/work-items/RE-001-i11363-w47-fork-hardfork-name-tables/replay.py
(cd research/work-items/RE-001-i11363-w47-fork-hardfork-name-tables && sha256sum -c MANIFEST.sha256)
```

Default replay compares regenerated measurements with the committed JSON;
`--write` regenerates that JSON. Temporary compiler objects stay under
`work/w47-hardfork/`. Three compiler invocations are sequential (one build job):
two positive builds and one default-PIC negative build. Exact argument arrays
and tool versions are retained in the measurements. Positive flags:

```text
rustc --edition=2021 --crate-type=lib --emit=obj -C opt-level=3
      -C overflow-checks=yes -C relocation-model=static model.rs -o <object>
```

Rust 1.95.0 (`59807616e`, LLVM 22.1.2), Linux x86-64, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33, GNU binutils 2.42. No libraries outside the
compiler's core are needed by the authored Rust; the verifier requires those
Python packages. No downloads, runtime probes, emulation, or network services.

Controls reject 189 individual string-byte bit mutations, 200 length-byte bit
mutations, all 25 one-byte-shifted string destinations, both shorter/longer
table extents (four checks), and swapping equal-length Frontier/Istanbul rows.
The PIC representation mismatch is preserved rather than normalized away.
`offline.log` records generation followed by independent default replay.

`make doctor`, `make verify`, and `make reproduce` passed; compact exact tails
are in `validation.log`, with full logs under `work/w47-*.log`. Doctor reports
Ghidra unavailable; this packet uses ELF parsing, Capstone and rustc only.
The coordinator owns final full-suite/catalogue checks and registry updates.

## Remaining gaps

This adds a build-backed comparison for 589 selected non-text bytes. It does
not close #11363 or #3929, identify the fork's exact upstream revision, compare
all consumer instructions or vtables, or reproduce section placement and the
whole ELF link. The next bounded question is whether the separate generic
hardfork lookup copy can be bound to the same independently generated object
with its consumer ownership checked separately.
