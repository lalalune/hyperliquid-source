# RE-001 · Issue #3906 · Owned vector insertion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `16d2bdf4431d6218ea56c0ecfe9c77db572abf7b` plus the
[occupied arm and test](../../../src/node115-base/src/l1_map.rs) in this change.

## Result

One previously unregistered complete ELF VA range, `0x3ce37d0..0x3ce39c8`,
reproduces as L1Map insertion. The independently linked body is 504 bytes.
453 positions agree raw. All 448 bytes outside fourteen four-byte linker
fields agree. The 51 differences are confined to those fields. No operands
were placed. [Records](records.json) preserve both hashes, differences,
actual linked addresses, helper comparisons, CFI and the 40-byte LSDA.

The [earlier location finding](../RE-001-node115-loc-edge-3ce396d/)
identified the bounds check. The lookup at `0x3ce37e9` precedes two paths.
A hit transfers three words to the result at `0x3ce38e7`, then overwrites
the stored value. A miss copies a 20-byte key at `0x3ce3910..0x3ce3921`
and a vector at offset 24 in a 48-byte deque row, or inserts in the tree.
The absent result has the high bit set at `0x3ce3947`. The two landing
pads take different arguments. The first releases the incoming vector at
its original address. The second uses a temporary at stack offset 112.
The integrated method now calls OccupiedEntry::insert, which takes the
value before borrowing the row. The Rust test checks that promotion and
replacement preserve ownership and distinguish empty from absent.

## Direct bindings

| Field offsets | #115 destinations | Checked interpretation |
| --- | --- | --- |
| 26 | `0x3cd2170` | L1Map lookup, 1096 B |
| 201 | `0x3707410` | B-tree vacant insertion, 387 B |
| 365 | `0x4547d00` | Deque insertion, 292 B |
| 409, 434 | `0x7c624d` | All 20 bytes of Out of bounds access |
| 416, 441 | `0x647dc88` | base/src/l1_map/entry.rs line 64 column 17 |
| 427, 452 | `0x64df770` → `0x1680bd0` | expect_failed |
| 465, 486 | `0x3cef090`, `0x3f1dbf0` | Two distinct 194-byte Vec drops |
| 473, 500 | `0x64df4c0` → `0x1680cab` | panic_in_cleanup |
| 494 | `0x63f0a50` | PLT jump, JUMP_SLOT and dynamic name _Unwind_Resume |

The replay decodes both images, checks source symbols, and compares
helper bodies outside their own compiler relocation fields for
identification only. Both cleanup functions advance by 352 bytes and
call the same destructor at offset 16 on both normal and unwind paths.
They release the allocation through `0x64df4a0` → `0x635de30` (sdallocx).
The CIE personality pointer resolves through `0x64efa28` to `0x5cad7b0`.
The replay compares CIE bytes excluding the resolved pointer, FDE
instructions after the LSDA pointer and the entire LSDA.

## Reproduction and limits

The probe stages the integrated insert method in the pinned
[split module](../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/).
It keeps insert out of line and uses the existing indexed borrow helper
to preserve the diagnostic location. Both builds use rustc 1.95.0,
Rust 2021, ThinLTO, opt-level 3, checked overflow, 256 codegen units,
vendored tikv-jemallocator 0.6.0 and retained linker relocations.
The primary build supplies the registered bytes. Its deque helper is
291 bytes because growth is a direct call. The upstream feature moves
the row type and push_back into a library, giving the indirect call
through the growth slot corresponding to `0x64eac48` → `0x4561720`.
Only that second build supplies the deque helper comparison.

The key and element types are layout representatives. The callback
stands in for the unreconstructed element destructor `0x3d85960`.
No helper, vtable, transitive identity, second window or gate is credited.
The full component denominator stays unknown. In a separate negative
probe at `0x2dbe480`, one compiled drop destination corresponded to two
node destinations. That insertion remains unregistered here.

```sh
python3 research/work-items/RE-001-i3906-a-vector-insert/verify.py
python3 -m unittest -v tests/test_foundation_a_*py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
python3 tools/byte_window_overlaps.py
```

[Offline output](offline.log) includes the corruption tests. No captured
binary or linked probe runs. Only the Rust test harness and offline checks run.
