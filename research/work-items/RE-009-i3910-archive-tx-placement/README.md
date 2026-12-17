# RE-009 #3910 · Archive transaction lookup placement and unwind

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source tree at `a9c19473ef9576689483f4613553c7abb11752a4` (archive source unchanged
from `dfb4bfb5180253dd573c54ca06e655dfa1ee3083`). ELF virtual addresses throughout.
Static comparison only. No gate change.

## Evidence

The tx hash caller at 0x2a26ad5 transfers to 0x2698760 (see the five bytes in
comparison.json). This is the Et lookup from [archive index](../RE-009-node115-archive-index/README.md).
The [earlier build](../RE-009-node115-archive-index-read/README.md) matched 815/950 bytes
raw and left the call operand at +0x1aa unbound. The foundation registration
`elf-rmp-message-readers-1a17fb0` now identifies the EvmTxLookup visitor in its
model. Assigning that instantiation to the rebuilt any_inner reference predicts
the missing displacement. This assignment is an inference tested by the caller
comparison. The callee has separate evidence and earns no storage bytes here.

The six diagnostic bytes c0023a20c000 are ambiguous in the image. The disjoint
stored archive decoder FDE 0x26985d0..0x269875e has a single RIP-relative
`lea rsi` (0x2698679) selecting the matching template at 0x4304a5. We infer the
adjacent lookup shares that template. Other assignments use the prior packet's
symbol-to-window mapping, unique GOT slots in .rela.dyn and the _Unwind_Resume
JUMP_SLOT and PLT stub. Each displacement is S + A - P. The placement function
never reads the target lookup body. object.json retains the new compiler's
35 relocation records and comparison.json lists predictions in the same order.
The unplaced bytes equal the earlier read-rebuilt.bin. placed.bin matches
950/950 with no masks (one existing window promoted, +135 equal bytes, no new
extent). The original comparison remains under prior_candidate.

FDE 0x112ba84 decodes to [0x2698760,0x2698b16). The object FDE and target agree
outside [4,12) and [17,21), the CIE backpointer, initial PC and LSDA pointer.
CIE 0x103d604 agrees outside [19,23), its indirect personality operand.
The resolved slot 0x64efa28 has a RELATIVE to registered rust_eh_personality
0x5cad7b0. All 80 compiled exception-table bytes match at 0x22ca50, including
landing-pad offsets. Metadata is outside the .text count. The checks also
reject one-byte window shifts, truncation, first and last byte flips, one bit
in each placed field, and a one-byte shift of the exception table.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
rustc 1.95.0 (59807616e), the prior probe Cargo.lock, release ThinLTO and
overflow checks. Its build.sh saves objects with empty native archives and
unresolved native symbols allowed. No output executable is run. This tests
Rust code generation only. Build in two fresh output trees.

```bash
d=research/work-items/RE-009-i3910-archive-tx-placement
p=research/work-items/RE-009-node115-archive-index-read
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
for i in 1 2; do
  deps=$(CARGO_BUILD_JOBS=5 bash "$p/build.sh" "$PWD/work/tx$i")
  mkdir -p work/obj$i
  cp "$deps"/archive_index_read*archive_block*rcgu.o work/obj$i/
  python3 -B "$d/check.py" --objects work/obj$i
done
python3 -B "$d/check.py"
```

Both builds reproduce object.json (Rust hash suffixes and anonymous label hashes
may vary, no instruction or data bytes normalized). To regenerate use
`--objects work/obj1 --generate --register` and `make catalogue`. Registration
uses tools/byte_windows_io.py on fp-storage and pins the evidence in the index.

## Limits and next experiment

The probe's own any_inner is 5,425 B versus the 5,436 B foundation window.
The sibling block-number lookup at 0x2698b20 is 1,062 B versus 1,041 B.
Neither receives credit. The probe reloads all three diagnostic String words
and checks its niche again. The target loads only capacity and pointer at
0x2698e23 and tests capacity at 0x2698e73. Try separating decode from diagnostic
ownership before assembling the optional u64. Cross-unit inlining, helper
identity, native linking, data layout outside the template and exception
records, and component-wide coverage remain open.

## Follow-up · reproduce the visitor from the archive call site

The negative result above is specific to the original probe. With the same
archive source at `9daf9eb398a6d9318f8320303a9c3658aa72ce79`, visitor.sh adds
a retained sequence-skip function to a scratch copy. It leaves index.rs and
the locked dependencies intact. rmp-serde 1.3.0 decode.rs:531,640,737 passes
different allow_bytes values through deserialize_any and deserialize_seq.
At 0x1a18102 the target passes 1 in edx before calling 0x19ccaf0. The short
build omitted that move. The additional use makes the compiler retain the
argument, consistent with specialization in the short build. It does not
establish which additional consumer the original binary used.

The caller still builds to the same 950 bytes before placement. visitor.py
follows the actual object symbol from its +0x1aa PLT32 field, then the
visitor's +0x158 field. It also checks the target transfers and all three
recursive references. The two downstream extents are already registered
by [the struct reader models](../RE-002-node115-elf-rmp-message-readers/)
and [recursive dispatch](../RE-002-node115-rmp-recursive-link/). This joins
the real storage instantiation to those windows. No extra registry rows.

| Target FDE start | Raw equal | Equal outside object relocations | 4-byte fields |
| --- | ---: | ---: | ---: |
| 0x1a17fb0 | 5,115 / 5,436 | 5,104 / 5,104 | 83 |
| 0x19ccaf0 | 1,473 / 1,553 | 1,473 / 1,473 | 20 |

Both FDE instruction streams match. The comparison excludes the length,
CIE link and initial PC at [0,12), verifies the PC range and augmentation size,
and excludes the visitor's LSDA pointer at [17,21). Its 92 exception bytes
at 0x1b2798 match exactly. The recursive helper has no LSDA pointer.
These checks leave CIE identity and downstream operands other than the
selected calls open. visitor.log records every mask as hex offset / decimal
ELF type / signed addend and both pairs of body digests.

Use the same prerequisites and locked fetch as above. No binary is run.

```bash
d=research/work-items/RE-009-i3910-archive-tx-placement
for n in 1 2; do
  bash "$d/visitor.sh" work/bridge$n
  python3 -B "$d/visitor.py" work/bridge$n/objects >work/bridge$n/result
  cmp "$d/visitor.log" work/bridge$n/result
done
```
