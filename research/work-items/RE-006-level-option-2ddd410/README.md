# RE-006 #3915 · Removal cleanup at 0x2ddd410

Orderbook, Linux x86-64 node #115, ELF VAs, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 3dcd92693bdb078bcc5f48d6ed2b8761aeb0dfd8. Static only.
Does the unwind path dispose of the optional removed level, and can its
inner iterator be distinguished from the outer level iterator?

## Evidence

* 0x23ce3e0 has RIP-relative Rust Locations at +0x17fb and +0x1fd9 for
  l1/src/book/book_orders.rs 137:44 and l1/src/book/level.rs 32:54.
  Its reachable +0x1d30 calls 0x2dcb770 and +0x1d35 compares the output
  tag to 2. This is structural reachability, with calls allowed to return.
* 0x2dcb770..0x2dcbc09 calls the registered deque search 0x24c8ac0 at
  +0x99. Its LSDA at 0x282520 maps the +0x365 collector call (0x236ca30)
  to +0x480 and the +0x3f6 iterator drop (0x2480ed0) to +0x468. Both
  pads reach the stack-address argument at +0x483 and cleanup call
  at +0x486. Normal flow does not. Resume follows at +0x48e.
* 0x2ddd410..0x2ddd513 returns for tag 2. At +0x15 the word at offset
  0x50 selects the tree when negation overflows. Otherwise zero capacity
  skips freeing and nonzero capacity scales by 24. The tree loop calls
  0x2447830 at +0xa6. Both the normal and exceptional paths test the
  capacity at offset 0x30 and scale it by 32 before deallocation. The
  LSDA covers [0xa0,0xab) with cleanup at +0xdf.
* Interpretation from the compiled specialization is removal returning
  Option<Level>, tag 2 for None, with a priority map dropped before the
  ring. These are layout constraints on this use. They do not recover
  the private type names, all fields or the caller's full semantics.

## Implementation and comparison

The verifier uses the existing priority-range Rust sources, swapping
priorities before ring as in RE-006-level-bulk-1cf6810. The allocator
probe comes from RE-002-node115-alloc-ring-row-units. Direct rustc 1.95.0
(59807616e), edition 2024, -O, overflow checks, rlib into ThinLTO staticlib
with saved objects, no Cargo graph or execution. The two fresh builds
per configuration agree. [windows.json](windows.json) stores input hashes,
unlinked text, all text relocations, frames, tables, helper Locations and
bindings. [offline.log](offline.log) records original differences and
controls. [bodies.bin](bodies.bin) contains only the placed cleanup.

The eight-unit build emits both functions. The four-unit build checks
the same cleanup text and exact CFI. The eight-unit cleanup FDE has
four extra trailing DW_CFA_nop bytes. Both have identical LSDA and CIE.
The eight-unit iterator matches the target CFI and LSDA. Frame comparison
resolves target pointers separately and checks the personality, range
and CFI, excluding record references. The four-unit iterator measured
958 bytes versus 938 in the target and is excluded from helper credit.

| FDE | Unplaced equal bytes | Fields | Placed equal bytes |
| --- | ---: | ---: | ---: |
| 0x2ddd410 | 239/259 | 5 | 259/259 |
| 0x2447830 | 906/938 | 8 | 938/938 |

No masks. PLT32 binds the iterator from the previously reviewed lower
bulk path and resume from the dynamic jump slot. GOTPCREL uses unique
RELATIVE slots for registered sdallocx and unwrap_failed. The helper's
two PC32 Location addresses are target-derived. The verifier compares
the 24-byte records and their relocated navigate.rs paths including
the compiled line and column values. This is a placement-qualified
comparison with known target addresses. Register only 0x2ddd410 as
rust-core under orderbook. The rust-alloc iterator already has a
foundation window. No new first-party bytes or gate changes.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33. From root
with work/ available, run the following offline checks.

```sh
p=research/work-items/RE-006-level-option-2ddd410
python3 -B "$p/verify.py" --rebuild >work/option-rebuild.log
cmp work/option-rebuild.log "$p/offline.log"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation uses --write and registration uses --register.
The ring-first control gives 219 bytes. Truncation, every changed
relocation, corrupted CFI and LSDA, tag, offsets, strides and substitution
of the outer 0x244a820 iterator fail. No whole-ELF, vtable, transitive
allocator, original build or runtime equivalence claim. Next compare
the full 0x2dcb770 removal body, including both exceptional edges.
