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
