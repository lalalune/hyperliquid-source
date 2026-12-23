# RE-012 #3927 · Checkpoint upload thread dispatch

Does the startup spawn site select the complete Rust closure table predicted by
the project checkpoint worker, including both linked destinations?

Linux x86-64 #115 only, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Replay revision fe0c0ddcf2fc6a0be6e6def8ac9aeea4a61fb969. Scope is node-runtime.
All publication files reside in this packet. No gate or registry edits.

## Reproduce at repository root

```sh
p=research/work-items/RE-012-node115-m-node-runtime-b
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py"
```

Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, rustc 1.95.0
(59807616e), cargo 1.95.0 (f2d3ce0bd). Requires the pinned artifact and
work/index/node-115-fde.tsv. build.sh gives exact commands for the fresh
two-job offline ThinLTO build under work/. Neither ELF is run.

## Observations

The prior RE-012-node115-node-checkpoint-worker README identified this address
and compared code. RE-012-i3927-node-runtime-relocations-wave3 refined code
relocations. Neither supplies a registered comparison of the table. No overlapping
data window in the main index or research/data-windows shards at inspection.
The local project identifies lalalune/hyperliquid-source in CONTRIBUTING and
the original worker packet explicitly cites #3927. This supports a valid
outstanding DATA task locally. Live issue state and authorship were unavailable.

* The FDE at 0x5614960 ends at 0x56150ca. Its RIP-relative LEA at 0x5614ccf
  resolves to 0x64aa7a8. The independently built node object selects the
  entire anonymous section by the checkpoint closure drop symbol, with two
  zero-addend R_X86_64_64 references to drop and FnOnce shim. Both named
  destinations resolve together in exactly one linked probe table.
* table.bin is the compiler section, 32/32 bytes equal to both linked file
  images before loader relocation. Size 80, alignment 8. Zero pointer bytes
  alone carry no identity. RELATIVE addends at +0 and +24 select 0x562abd0
  and 0x561fed0. The latter's first two GOT calls resolve to spawn hooks
  and worker in both images. offline.log records raw matched counts and
  normalized hashes over all four complete FDEs against linked symbol sizes.
* Code only uses the previous worker compiled.json relocation offsets and
  widths as masks, zeroing those fields in all three images. No data masks.
  The replay rejects two adjacent tables, a third whose drop has a code twin,
  each isolated pointer substitution, swapped slots, zero size and one
  changed unmasked byte per body. The owner xref and exact relocation
  destinations distinguish copies that code matching alone cannot.

## Interpretation and limits

This supports the checkpoint upload FnOnce table association. candidate.json
is one proposed data row only. No new code credit. The MIT project probe
is copied at build time with vendored anyhow 1.0.86. Its allocator dependency
requires unavailable offline cc 1.14.0. System allocation alone yielded
110/362-byte drop/entry bodies. The independent compile-only ABI model
passes a size and a log alignment hint when alignment exceeds 16 or size,
as suggested by 0x561ff64..0x561ff7c. Its separately compiled libc free
ignores hints. This does not establish allocator identity, all masked
helper edges, runtime side effects, source uniqueness or module equivalence.
make doctor reported no Ghidra. make verify passed signatures and imports
then stopped at the preexisting tools/elf_index.py packet digest mismatch.
