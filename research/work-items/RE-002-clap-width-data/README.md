# RE-002 #3929 · Source paths and constants used by the nine help callers

Dependencies, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Follow-up to [the nine compiled width callers](../RE-002-clap-width-013/).
Are their data references consistent with the published sources when the
three crate paths are remapped to the observed vendor tree?

## Reproduce

Use the same locked probe, tool versions, input hashes and build flags as
the caller packet (Wave 5 extraction at 62418c8485, rustc 1.95.0, Python
3.12.3, pyelftools 0.33). Reproduce its unremapped work/new13a first.
From the repository root, in Bash with fresh target directories, run

```bash
set -e
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for name in clap textwrap unicode_width; do
  path=$(awk 'NR==1{print $2}' work/new13a/release/deps/$name-*.d)
  RUSTFLAGS+=" --remap-path-prefix=${path%/src/lib.rs}=/home/ubuntu/hl/code_Mainnet/z_vendor/${name/_/-}"
done
for run in patha pathb; do
  cargo +1.95.0 build --offline --locked --release --manifest-path work/c13/Cargo.toml --target-dir work/$run
done
p=research/work-items/RE-002-clap-width-data
python3 "$p/compare_data.py" work/patha work/pathb work/new13a >work/checked.json
cmp "$p/references.json" work/checked.json
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The [raw report](references.json) gives ELF virtual addresses of the
four-byte displacement fields, their destinations and the compiler data
in hex. The remapped builds preserve all nine unlinked section hashes and
the 617 relocation offsets, kinds and addends. Anonymous LLVM symbol
suffixes can change. Pair by function symbol and field within its complete
extent. Read PC32 destinations from the authenticated target at field end
plus signed displacement (all addends -4). No operand placement or registry
credit is used here.

* 123 fields select 27 literals (354 B), including the four-byte scalar
  at 0x45a1a4. Use the symbol size or full section for individual constants
  and one entry for the merged scalar pool. Four more fields select a
  16-byte slice descriptor at 0x6406228 pointing to four spaces at 0x45a128.
* 66 fields select 38 distinct 24-byte Location records. Compare the
  on-disk descriptor, then follow the RELATIVE addend to check every
  filename byte. The 12 clap help.rs and 20 textwrap lib.rs locations
  agree, as does unicode-width tables.rs line 45 column 29 via the field
  at 0x165ca98 and descriptor at 0x6406810. The unremapped build differs
  at all 33 vendor paths and lengths while preserving the coordinates.
  Five compiler library locations agree without remapping. Moving each
  descriptor or filename by one byte and flipping a line bit fail.
  Among RELATIVE-backed records in .data.rel.ro with the same path pointer,
  all 32 clap/textwrap descriptors occur once each. The unicode-width
  descriptor also occurs at 0x64c75e0. The field at 0x165ca98 selects
  0x6406810 specifically. A source coordinate alone is ambiguous.
* 24 fields reference six tables. Check complete on-disk bytes and the
  offsets of all 130 RELATIVE fields against object R_X86_64_64 positions.
  For the 125 fields at 0x6406130, 0x6406c88, 0x6406db8 and 0x6406ee8,
  also compare every destination with the [AnyArg assignments](../RE-002-node115-clap-anyarg-link/linked-comparison.json).
  This cross-check uses existing assignments. The report lists compiler
  symbols for each slot. Independent method identities for the
  five other slots at 0x64060b8 and 0x64063b8 are open.

## Limits

Both remapped builds reproduce the same data. The paths are observed
target strings used as build inputs. Their agreement demonstrates a
compatible directory layout and source coordinates. It cannot distinguish
a literal vendor checkout from path remapping or exclude a private patch.
These 217 data references leave 59 code PC32 fields, 104 PLT32 and 237
GOTPCREL fields outside this check, including calls addressed in the
caller packet. No new windows or gate change. Next compare the five
unassigned table slots to complete compiler methods and check aliases.
