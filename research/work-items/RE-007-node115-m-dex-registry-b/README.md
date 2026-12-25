# RE-007 #3920 · DEX registry visitor tables on #115

Does a separately linked Rust formatting model reproduce the complete tables
pointing to the DEX registry visitor methods, including the pointer destinations?

Base main `45bdeafe4ff102700e1fd6186ba8396f6b380345`. Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reads only. All publication files are local to this packet.

## Scope and prior work

The catalogue reports 3/4 for dex-registry. RE-001-i3920-dex-registry-relocations
ties #3920 to this component and covers formatter code. RE-010-dex-hip3-low
and RE-010-dex-hip3-schema already discuss individual entries at 0x644bc58
and 0x647fb20. RE-007-node115-dex-registry-table-data-identity covers other
objects including field arrays. The bridge visitor packet concerns other labels.
New here is a linked comparison of 49 complete tables with zero overlaps in
the base data registry and its shards. Local evidence supports an outstanding
technical gap. No hosting lookup or independent issue author verification.

## Replay from repository root

```sh
P=research/work-items/RE-007-node115-m-dex-registry-b
mkdir -p work
python3 "$P/replay.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0
(59807616e 2026-04-14), GNU objdump 2.42 for initial inspection.
The replay creates a temporary directory under work and invokes
`rustc +1.95.0 -O -C lto=fat -C panic=abort --crate-type cdylib --emit=obj,link --out-dir "$temp" "$P/visitors.rs"`.
The initial default LTO setting left an out-of-line write_str jump.
Fat LTO inlines it. Neither ELF is executed. Initial anchor and log generation
used `python3 "$P/replay.py" --record` with work/index/node-115-fde.tsv.
Normal replay compares outputs without rewriting them.

## Observations

The seed catalogue is empty. The fp-dex-registry byte shard supplies 33
25-byte methods under ten distinct dex-registry Visitor::expecting labels.
Three action-wire rows are excluded. Scanning .rela.dyn for symbol-zero
R_X86_64_RELATIVE references to those methods finds 49 entries. For each,
anchors.json pins one RIP-relative LEA and the caller and method FDEs.
Replay decodes the target PC-relative FDE starts and ranges directly and
disassembles from the caller start through the LEA. This is one witness
per table, not a complete xref census.

Each exported Rust reference leads through an object R_X86_64_64 at +8
to a complete 32-byte section aligned to eight, then another at +24 to
a formatter with one PC32 at +14 (addend -4) targeting a complete string.
The linked cdylib resolves the same chain. tables.bin concatenates the ten
Rust input tables in sorted label order. All 49 node tables match raw,
four u64 words (0,0,1,0), with exactly one relative relocation at +24.
For example 0x6424970 resolves to 0x2d4a0a0 for struct SetSubDeployerInput.
The formatter comparison recomputes only the four-byte RIP displacement
from the observed string and method VAs and compares all 25 bytes and
the exact string. No table masks or target bytes enter the Rust build.

## Inference and limits

A zero-sized, alignment-one visitor with a single formatting method explains
these extents. Original trait names, linker placement and unique identity
among equivalent copies remain unknown. The seed map supplies the expected
label per method. This does not predict absolute addends or distinguish
interchangeable same-label methods. Only tables are proposed in candidates.json.
No new code or string credit, registry edit, gate change or module equivalence.

## Evidence

- Change types: non-ui
- Test results: record and clean replay passed on the base above. Initial
  make doctor passed at bf0aa906413e5f939677e90712503e713629347f.
  make verify timed out then failed on retry at the existing tools/elf_index.py
  packet digest mismatch. Shared checks and catalogue integration deferred.
- Proof of change: 1,568 raw bytes, 49 relocation chains, 196 rejected controls.
  For each table a +8 shift fails the header, a +1 method pointer fails
  membership, and both the nearest different-label family table and its
  substituted method pointer fail string equality despite matching headers.
- Runtime logs: replay.log and comparison.json include the offline summary,
  Rust and node bytes, VAs, relocations, LEA witnesses and control failures.
- UI video: N/A
- Benchmarks: N/A
- Hardware: N/A
