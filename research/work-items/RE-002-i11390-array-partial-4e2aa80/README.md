# RE-002 #11390 · The partially consumed one-event array

Foundation allocation, rust-core and rust-alloc dependencies. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`. All addresses are ELF
virtual addresses and ends are exclusive. Only static comparisons.

The [earlier probe](../RE-002-i11390-sysroot-dec25-w1/README.md)
matched the destructor of one 152-byte event but could not inline it
in `PartialDrop::partial_drop`. Can one build produce both the normal
inline loop and the cleanup call to the same element destructor?

## Build and observation

[probe.rs](probe.rs) uses the layout of the MIT [book event probe](../RE-006-i3915-book-event-release/record.rs).
Mapping a one-element array iterator into variant 7 of a 712-byte row
forces the array cleanup. The probe also retains a slice drop. The
[compiler driver](check.py) appends the existing
[allocator model](../RE-002-i11390-sysroot-dec25-w1/harness/jem_shim.rs)
as a module and emits objects only. The allocator imports remain undefined.

| LLVM inline threshold | Event | PartialDrop | Calls to Event from PartialDrop |
|---|---:|---:|---:|
| 225 | 239 | 119 | 2 |
| 800 | 239 | 349 | 1 |

At 800, the element bytes stay unchanged. Normal iteration inlines the
string and tree releases. On unwind the remaining elements go through
the outlined destructor. The registered event at `0x4e517c0` and
the new range `0x4e2aa80..0x4e2abdd` both match one build outside
their object relocations. The latter adds **349 bytes** to the comparison
registry.

The same source with eight codegen units and inline threshold 85 also
matches the caller at `0x5b6ddf0..0x5b6deeb`, adding **251 bytes** for
**600 new bytes** in total. The 225 control with two units emits a
178-byte caller. These are separate object builds. We make no claim
that one configuration reproduces both functions.

The caller at `0x5b6ddf0` calls the array helper at `0x5b6de93` on
return and `0x5b6ded8` on unwind. The helper skips the loop on equal
range endpoints. At `0x4e2aa9c` it multiplies the starting index by
152. The two calls at `0x4e2ab7e` and `0x4e2ab87` release tree fields.
The six call-site entries include distinct cleanup offsets 278 and 273
for those two calls. The remaining-element loop at `0x4e2abb0` calls
the element destructor at `0x4e2abbf`. FDE `0x13015b4` covers exactly
349 bytes. Its CIE at `0x103d604`, CFA program and 45-byte exception
table at `0x37c4a0` agree with the compiler object under the repository
unwind reader's normalization of pointers. The personality resolves
to `rust_eh_personality`.

## Placement

[records.json](records.json) retains the raw ET_REL bodies and hashes,
symbol names, four-byte fields, addends, call-site tables, unwind inputs
and the lower-threshold result. Local LLVM number suffixes are removed
from symbol names. The 239-byte element has 11 fields. Resolving them
in the existing element comparison supplies the four shared bindings
**before** comparing the candidate. The element address itself is
the fifth input. The target does not supply any replacement code bytes.

| Object offsets | Relocation | Binding |
|---|---|---|
| 59 | GOTPCREL | deallocator slot `0x64df4a0` → `0x635de30` |
| 255, 264, 286 | PLT32 | tree cleanup `0x5242f10` |
| 320 | PLT32 | element `0x4e517c0` |
| 333 | PLT32 | resume `0x63f0a50` |
| 339, 345 | GOTPCREL | cleanup panic slot `0x64df4c0` → `0x1680cab` |

Each addend is −4. The [placement](placed.bin) computes each signed
displacement as binding minus field VA minus four. Of 349 bytes,
321 are equal raw and all 317 outside the fields agree. All 349
agree after placement, with no mask. The replay rejects an altered
field target even when a masked comparison would accept it.

The [caller placement](outer.bin) uses seven analogous fields. At offsets
73 and 130, both memcpy calls resolve to observed GOT slot `0x64df508`.
At 203 the reserve call resolves to observed FDE start `0x5963a10`.
These two destinations are inputs from the linked image. At 164 and
233 the PartialDrop calls bind to the other new window. At 241 and
247 the unwind and panic destinations are shared with the helper.
There are 227 raw equal bytes, 223 of 223 equal outside fields and
251 of 251 equal after placement. The CIE and CFA agree, as do the
four call-site entries with landing pads at offsets 216 and 245.

## Reproduce

From repository root with the pinned node. Tested on macOS arm64 with
Python 3.14.5 and rustc 1.95.0, x86_64-unknown-linux-gnu, edition 2021,
opt-level 3, overflow checks, v0 symbols, 2 or 8 codegen units, --emit=obj.
No probe, captured code or allocator library executes.

```sh
p=research/work-items/RE-002-i11390-array-partial-4e2aa80
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/check.py" | diff -u "$p/offline.log" -
python3 -B -m unittest discover -s tests -p test_array_partial_4e2aa80_115.py
python3 tools/byte_window_overlaps.py
```

The driver compares two fresh builds per matched configuration and the 225 control. The tests
change every code byte in turn, shift all fifteen field destinations,
alter relocation metadata and corrupt unwind records. [offline.log](offline.log)
lists the resolved operands and exception bytes.

The threshold is empirical. Original build settings, application types,
final linkage, and recursive equality of callees remain open. No first-party
credit or gate change. Next test whether one codegen configuration
can reproduce both functions together.
