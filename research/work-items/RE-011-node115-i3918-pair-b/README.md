# RE-011 · #3918 pair B · HyperEVM database clone cleanup

Component `evm`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c46f43fc0e5afb0a7209083e0039c82aabd73194`.
Local `origin/main` at `f43d954ab3a8ef2b46ae7274ebef8d4aa866a83e` agrees on the
selected harness, code shards and unwind readers. Static comparison only.

**Question.** Does the independently derived clone at `0x518d140` reproduce
the exception paths for a partially cloned database and map? Yes. Both
map clone calls and the missing-root failure share the same cleanup.
An exception during the cleanup itself selects a different landing pad.

## Before this comparison

The [existing clone](../RE-011-node115-evm-db-pair-clone/README.md) tested
the 305-byte code body and destinations. The [checkpoint evidence](../RE-011-evm-db-checkpoint-hashes-115/functions.tsv)
identified the FDE, CIE and LSDA addresses. Those observations left the
compiler's unwind bytes and protected ranges unverified. The selected
`fp-evm.json` entry has no unwind comparison. [validation.log](validation.log)
records no overlapping data window in the root and 300 shards and no
hit in the checked #11364 ledgers, including the local main sweep.
This is a bounded prior-work check. The base progress table counts 591 EVM
windows. The shared working copy showed 595 during validation. The
selected input files still matched HEAD.

## Reproduce

Run at repository root on Linux x86-64 with installed rustc 1.95.0
(`59807616e`, LLVM 22.1.2), Python 3.14.10 and Capstone 5.0.7.
The log also includes GNU objdump 2.47 excerpts.

```sh
p=research/work-items/RE-011-node115-i3918-pair-b
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier uses one CPU and sequential compiler jobs in ignored
`work/i3918-pair-b/`. It checks a fresh report against [records.json](records.json).
Use `python3 -B "$p/verify.py" --emit` to print it. No network, Cargo build,
executable link, node execution or probe execution is needed.

## Implementation and comparison

The MIT Rust inputs are the clone harness introduced in
`8b9b8bd7c171ee9b345a4c5ab1ecb9abaf4c68db`. In scratch the verifier removes
only the global jemalloc declaration and import, then compiles the database
stand-in as an rlib and the main crate to ThinLTO objects. This omits the
native allocator build. The derived clone still matches the prior registered
object bytes and all nine relocation records. The two fresh selected objects
are byte-identical. Exact rustc commands, input hashes including the original
Cargo.lock, raw records and differing offsets are in records.json.

One STT_FUNC covers the complete section and the FDE covers
`[0x518d140,0x518d271)` (file offset `0x518c140`). A direct call at
`0x55ed094` reaches it. Text is 272/305 raw and 269/269 outside the
nine four-byte PC32, PLT32 or GOTPCREL fields with addend -4. The
verifier checks each instruction and destination. No new code credit.

## Evidence

All addresses are unrebased ELF VAs. These three metadata sections
have equal file offsets and VAs. No metadata bytes are masked.

| Record | VA | Object bytes equal | Equal after placement |
|---|---|---:|---:|
| Frame description entry (FDE) | `0x1327ce0` | 45/56 | 56/56 |
| Language-specific data area (LSDA) | `0x392ba0` | 44/44 | 44/44 |
| Shared common information entry (CIE) | `0x103d604` | 28/32 | 32/32 |

* The `.eh_frame_hdr` row at `0xc644dc` gives FDE position F. The
  44-byte compiler table occurs exactly once in `.gcc_except_table`,
  giving L. The parser consumes 41 bytes. Three trailing zero bytes also
  agree. The next physical FDE at `0x1327d18` references `0x392bcc`,
  exactly L + 44.
* Two CIEs agree outside the personality displacement. The object's
  `DW.ref.rust_eh_personality` has an R_X86_64_64 reference. The target
  RELATIVE record at `0x15f798` binds slot `0x64efa28` to the registered
  raw-equal Rust personality at `0x5cad7b0`. Only CIE C at `0x103d604`
  points to that slot. The other at `0x13d7108` selects
  `__gxx_personality_v0` through `0x64fee68`.
* Before comparing with the target FDE, the verifier computes its
  back-pointer at +4 as F + 4 − C and its PC32 fields at +8 and +17 as
  PC − (F + 8) and L − (F + 17). CIE +19 holds slot − (C + 19).
  The complete frame program and padding survive unchanged. The
  repository-format unwind digest is `5a276064f1efb17d`.

The six LSDA rows cover eight calls. The database clone at `0x518d164`
has no local landing pad. Calls at `0x518d19c`, `0x518d1b0` and
`0x518d24e` select `0x518d256` with action zero. The pad saves RAX and
passes the original clone destination `rsp+0x38` to `0x51c3190` at
`0x518d25e`, then calls `_Unwind_Resume@plt` at `0x518d266`. The drop
call itself has action 1, filter −1 and landing pad `0x518d26b`,
where GOT slot `0x64df4c0` resolves to `0x1680cab`. The compiler symbol
identifies this last call as `panic_in_cleanup`.

## Results and limitations

Nine private target mutations and one object relocation mutation were
rejected at the recorded checks. The single-codegen-unit build without
ThinLTO produced 1,510 bytes and failed the 305-byte extent requirement.
The verifier gives no partial credit to that build.

The new result covers one FDE and one exception table. The CIE is shared.
The database and map types remain layout inferences. This probe does
not establish callee bodies, allocator identity or runtime behavior.
No registry or gate changes. Repository-wide checks belong to the coordinator.

The [bulk ledger](../RE-002-node115-unwind-comparison/results.tsv) already
matches the unwind record of cleanup callee `0x51c3190` to the separate
`EvmTables` model (harness 1231, symbol 13831). The next question is
whether that model and this clone reproduce both bodies and both
exception paths in one build.
