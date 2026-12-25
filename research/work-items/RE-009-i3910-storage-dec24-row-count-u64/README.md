# RE-009 #3910: row tracker probe with a u64 key suffix, 0x51eb190 (1,625 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- One complete `.eh_frame` FDE, `0x51eb190..0x51eb7e9`: `BTreeMap::Entry::or_insert_with` for the tracker state of a
  table without key prefix part and with a `u64` suffix. The table scan is inlined into it.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  rustc is called directly and only std is used. No Cargo.lock, no registry crate.
- It is an `alloc` function instantiated with a first-party closure, so the window is registered as `rust-alloc`, not as
  first-party.

## Question

The 32-byte-key instances 0x51eb7f0 and 0x51ebd90 are matched in
[RE-009-i3910-table-entry-count](../RE-009-i3910-table-entry-count/README.md). This one stayed open because its suffix
parser keeps tests that look redundant. Which source gives the exact body?

## Observations

- All 1,461 bytes outside 41 relocation fields are equal. The calls go to the registered `u64` row key builder
  0x57c48f0, the prefix builder 0x57c4620, the B-tree insert 0x4c3b250 and the two iterator drops; `verify.py` pins them.
- The scan is the one of the sibling: seek to the full key, walk while the prefix matches, keep the first and last
  suffix and a saturating row count, stop at the first row for table kinds 1, 3 and 4, nothing for kinds 21 to 28.
- A suffix of 0 bytes gives no key, 8 bytes give a big-endian number, other lengths are skipped but still counted.
- The unwind record is equal: [RE-009-i3910-storage-dec24-row-count-u64-unwind](../RE-009-i3910-storage-dec24-row-count-u64-unwind/README.md).

## Inferences from the build controls

Each choice is needed by this model; other spellings may give the same code.

- After `read` finds nothing, a second function returning an `Option` is asked before the key helper gives up. It must be
  opaque until link time and then turn out to be empty. With a literal `None` in its place the body has 1,485 B, without
  the second attempt 1,519 B. What the real second attempt is, #115 does not show: at link time nothing is left of it.
  `Vec::new().pop()` in `harness/table.rs` is a placeholder for it.
- The suffix is copied into a local array and reduced over `0..count`, as in
  [the range scan 0x2698000](../RE-009-i3910-storage-dec24-range-scan/README.md). Direct parsing gives 1,492 B.
- The probe has to be part of the final crate. As a library in between, the same source calls both key builders
  through the GOT.

## Limits

- The same harness gives the two 32-byte-key instances with three wrong bytes (a `test`/`cmp` pair and its jump at
  +571). With `.or(None)` after the key helper these two are equal and this function is not. So one detail of how the
  result is consumed is still unknown. The siblings stay registered from their own packet.
- `harness/table.rs` and `harness/rocksdb.rs` hold stand-ins that fix sizes, offsets and drop behaviour. All names are
  inferred. The third probe table in `harness/row.rs` only controls the order of functions in the object.
- Bodies are unlinked here: destinations are checked, not placed. They are placed in
  [RE-009-i3910-storage-dec24-row-count-u64-placement](../RE-009-i3910-storage-dec24-row-count-u64-placement/README.md).
  `src/node115-db` is unchanged. No gate changes.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-row-count-u64
    python3 -B $p/verify.py --self-test --rebuild        (about a minute)
    python3 -m unittest tests/test_storage_i3910_dec24_row_count_u64_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE extent.
`--rebuild` makes two builds under an empty `CARGO_HOME`, which stays empty, and requires identical output; the five
source controls must not match. `offline.log` is one run.
