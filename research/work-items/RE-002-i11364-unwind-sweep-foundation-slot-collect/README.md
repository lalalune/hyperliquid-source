# RE-001 #3906 and RE-002 #11364 · Three Foundation map collectors

Linux x86-64 node #115 at SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on main `5a73fcd0280`. Which iterators account for these
outgoing calls from the provisional Foundation list? The
[map constructors](../RE-001-node115-base-l1map-from-iter/) used opaque
iterators. Their recorded callee mismatches remain in place.

| Caller VA and displacement field | Collector FDE | Bytes | RELA fields | Inferred iterator |
|---|---|---:|---:|---|
| 0x2cfd720 + 70 | 0x236b1e0..0x236b4fb | 795 | 12 | Spot totals or available amounts |
| 0x4d55950 + 70 | 0x5b78020..0x5b7833b | 795 | 12 | Same projection |
| 0x4d54360 and 0x4d55040 + 40 | 0x5b796b0..0x5b798d0 | 544 | 10 | Original indices and borrowed rows |

All four caller offsets are decimal. Replay decodes the E8 calls in #115.
The three complete compiler symbols counted by destination match 2,134
bytes after placement. There are two distinct compiled bodies. The
[unwind records](results.tsv) match including CFA padding, CIE,
personality, LSDA and types under the shared comparator. These are
`rust-alloc` dependency windows outside the provisional 5,247 entries.

## Observed behavior and model

The 544-byte loop advances by 272, skips rows with initial dword 2 and
keeps a checked enumeration index even across skipped rows. The retained
pairs hold the original index and the address before advancing. The
remaining count at +24 decreases with saturation and informs allocation
and growth. Both checked increments point to the compiler's
`enumerate.rs` at 82:9 through 0x64bc368. The probe reproduces that path
and coordinate. The record tail, upper size hint and original row type
remain inferred. The two-unit build with the allocator in the library
matched code but added four CFA bytes. Moving the allocator to the
driver resolved that difference. The 537-byte relative at 0x235f180
remains open. An inlined iterator variant produced 532 bytes with an
extra zero allocation branch and different length stores.

The 795-byte pair reads a 72-byte iterator followed by a pointer to a
flag. The small case walks two deque spans of 32-byte entries. The
large case calls tree iterator next at 0x2388be0 or 0x51364e0. The
[earlier spot analysis](../RE-007-i3916-portfolio-margin-sim-emulation-115/)
supports the field interpretation. Flag 1 keeps the total. Otherwise the
loop subtracts the second word from the first. On underflow it calls
[overflow_event](../RE-001-node115-overflow-event-identity/) with zero
through 0x64e4ea8 and emits zero. Both call paths in each copy use
0x6487478, which resolves to `l1/src/qtys/impl_wei.rs` at 6:1. The Rust
probe reports `probe/spot.rs` at 53:18. That diagnostic data differs.

Using the Boolean as a branch directly gave a compare against zero and
the inverse branch at +139 and +140. Comparing its byte value with one
reproduces both instructions. An enum layout can give the same code.
The independent totals projection keeps a second collector in the same
object. Compiling the spot projection alone added four trailing CFA
bytes. No credit is taken for the control projection.

## Reproduce offline

Run from the repository root with Rust 1.95.0 and Python 3.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-slot-collect
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_slot_collect_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Build flags](build.sh) select two or sixteen codegen units and ThinLTO.
The spot build sets LLVM's inlining threshold to 100 to keep tree
iteration out of line. These settings are witnesses. The allocator
model comes from the MIT map constructor probe and the iterator from
`src/node115-base/src/l1_map.rs`. Only the local Rust tests run. The
driver stops at object emission with a no-op linker. Tests cover empty
inputs, skipped indices, growth, both storage layouts, a wrapped deque,
holds and event counts. See the [offline log](offline.log).

[Records](records.json) preserve unplaced bytes and compiler fields.
The [replay](replay.py) checks addend −4 at extraction and requires
zero-filled fields. It writes each signed displacement as the observed
slot, local data address or direct target minus the field end. It checks
all dynamic bindings and both source records. The final comparison
uses no masks. Corruption controls change each field and slot, the
stride, first flag comparison, record order, source coordinate and CFA.
The observed addresses supply link inputs. Callee implementations,
independent link layout, first-party ownership and full identity remain
outside this comparison.
