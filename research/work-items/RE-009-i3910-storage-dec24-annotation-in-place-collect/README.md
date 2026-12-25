# RE-009 #3910: annotation keyword in-place collect 0x3d5ccf0 (414 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- One complete `.eh_frame` FDE, `0x3d5ccf0..0x3d5ce8e`: `alloc::vec::in_place_collect::from_iter_in_place`
  for the HIP-3 annotation keyword collect, `Vec<String>` into `Result<Vec<String>, Error>`.
  It was on the #3910 storage list. Its only caller is try_process 0x3d5c180 (registered as foundation /
  rust-core by [RE-001-node115-l1-annotation-iter](../RE-001-node115-l1-annotation-iter/README.md)),
  so it is registered as foundation with dependency `rust-alloc`: sysroot code instantiated in the node.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling,
  ThinLTO. rustc is called directly and only std is used. No Cargo.lock, no registry crate.

## Observations

- All 390 bytes outside 6 relocation fields are equal (390 raw-equal). The destinations are try_fold
  0x3d3ae00, IntoIter<String>::drop 0x3d57ac0, `_Unwind_Resume` and three GOT loads of the `sdallocx` slot.
- The same build also gives try_fold 0x3d3ae00 and try_process 0x3d5c180 with all bytes outside their
  relocation fields equal. Both are already registered by other packets and are not counted here.

## What the source needed

Each choice is needed by this model; other spellings may give the same code.

- `check::<N>` (the length test) carries no inline attribute. With `#[inline(always)]` the shunt stores only
  the 0x158 tag, and try_fold differs from 0x3d3ae00. Left unmarked, the whole result slot is copied into the
  residual, as #115 does (it writes the previous accepted string words after the tag).
- The error enum has every tag up to 0x1a1, so its drop glue stays out of line (0x3d57b80 in #115). With the
  earlier 24-variant stand-in the drop is inlined into try_fold.
- The landing pad of 0x3d5ccf0 calls 0x3d57ac0 with no terminate pad after it, so that drop was known not to
  unwind. In the build that holds when `IntoIter<String>::drop` shares a codegen unit with the `raw_vec` and
  `vec` drops it calls, so LLVM infers `nounwind` before ThinLTO. That happens with codegen-units 4 plus the
  four `ca*` fallible slice collects. Those collects are a build device that sets the unit partition; they
  are not recovered code.

## Limits

- `harness/names.rs` names and the error enum are stand-ins that fix layout, drop placement and unwind behaviour.
  The enum payload types are not recovered.
- Bodies are unlinked: relocation destinations are read from #115 and checked, not placed. No gate changes.
- Source controls (in `offline.log`): without the company collects, or with 16 units, the function is 418 B and
  keeps a `panic_in_cleanup` pad.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-annotation-in-place-collect
    python3 -B $p/verify.py --self-test --rebuild        (about 30 seconds)
    python3 -m unittest tests/test_storage_i3910_dec24_annotation_in_place_collect_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE
extent. `--rebuild` makes two builds under an empty `CARGO_HOME`, requires identical output, and requires both
source controls to fail. `offline.log` is one run.
