# RE-001 #3906 · foundation: Rust literal sections at PC32 references of foundation harness builds

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.
Partial: this closes some `.rodata` literal data referenced by registered code. It does not close
the remaining open `.rodata` targets of the
[foundation data closure](../RE-001-node115-foundation-data-closure/README.md), the
`.data.rel.ro` records or any relocation or unwind gate.

## Question

Which complete read-only literal sections referenced by registered code can be reproduced from
the foundation harness builds that already reproduce that code?

## Method

[replay.py](replay.py) loads `compare()` of
[RE-001-node115-rust-literal-rodata](../RE-001-node115-rust-literal-rodata/README.md) unchanged
and gives it fifteen harnesses ([build.sh](build.sh)) instead of the dispatch builds, as
[RE-001-i3925-vaults-rodata-literals](../RE-001-i3925-vaults-rodata-literals/README.md) does for vaults.
The harnesses were chosen because their packets reproduce foundation windows that reference open
`.rodata` targets of the data closure. The rules are those of the literal packet: the compiled
function must equal its registered window except zero-filled relocation fields; the literal must be a
whole unmerged `.rodata.*` input section (ALLOC only, no relocations, at least 8 bytes) reached by a
PC32 field whose decoded RIP operand ends the instruction; the whole payload must equal node #115
without masks, differ one byte to either side, and three bit flips per section must be detected.
Sections already registered by other data-window evidence are skipped. Each section is allocated to
the component (and dependency tag) of the first matching consumer window: one consumer, not
exclusive ownership. Build key 5 is not used because the shared `compare()` reserves it.

## Result (see [offline.log](offline.log))

- 65 new sections, 1,852 bytes, all raw-equal, from 22 consumer windows, all reached by LEA.
- By shard: fp-foundation 38 (703 B); dependency-tagged rows with foundation consumers:
  rust-alloc 7 (426 B), rust-std 5 (300 B), vendored-crates 8 (211 B); other owners:
  storage/vendored-crates 3 (115 B), action-wire 1 (48 B), evm 1 (14 B), node-runtime 2 (35 B).
- A dry run on main c3a7dcd350 found 123 sections (2,845 B). By ff11645bf7 other packets had
  registered 58 of them; they are skipped, not credited here.

## Negative results

- Every build except 2, 11, 12, 14, 16, 17, 18 fails at the final link (`sdallocx` or
  `_rjem_malloc` undefined without the packet allocator setup). The compiled objects are
  written before the link (`-Csave-temps`) and are what the replay reads.
- RE-001-node115-foundation-worker and RE-015-node115-binary-path/harness do not build with
  `--offline` (a dependency is not vendored); they are left out.
- Builds 3, 6, 7, 9, 15, 17 add no section beyond the earlier builds.
- The other open `.rodata` targets are not reproduced here (merged strings, or consumers without a
  buildable harness; not measured).

## Reproduce

From the repository root, Linux x86-64, rustc/cargo 1.95.0, Python 3.12 with Capstone and pyelftools:

    bash research/work-items/RE-001-node115-foundation-rodata-literals/build.sh "$TMPDIR/rlit"
    python3 -B research/work-items/RE-001-node115-foundation-rodata-literals/replay.py "$TMPDIR/rlit" --discover
    python3 -m unittest tests.test_foundation_rodata_literals_115

Registration used `replay.py OUT --discover --register`, which writes
[compiled.bin](compiled.bin), [records.json](records.json), the `*-foundation-literal.json` shards and
the evidence digests in `research/data-windows.json`. `offline.log` is the output of that run.
