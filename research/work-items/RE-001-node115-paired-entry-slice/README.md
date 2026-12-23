# Paired entry and iterator cleanup at 0x2776f90 and 0x2307f50

RE-001 #3929, foundation / rust-core. Linux x86-64 node #115 at
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. No gate changes.

## Observations

The previously unattributed S3 row 29546 has FDE at 0xd56734 covering
[0x2776f90, 0x277708c). Zero length in RSI jumps to the return at
0x277708b. Otherwise the loop starts with R14 at RDI + 496 and advances
by 648 per entry. Relative to the entry, the four capacity words and
the optional guards are as follows.

| Order | Capacity offset | Extra skip condition | Scale instruction |
| --- | ---: | --- | --- |
| 1 | 192 | none | 0x2776ff8 |
| 2 | 96 | dword at 56 equals 2 | 0x2777023 |
| 3 | 488 | none | 0x2777041 |
| 4 | 392 | dword at 352 equals 2 | 0x2777072 |

Each path skips 0x8000000000000000 and zero, loads the following word
as the allocation pointer and passes 32 times the capacity in RSI.
The only object relocation is R_X86_64_GOTPCREL at +43, width four,
addend -4, for `_rjem_sdallocx`. The instruction at 0x2776fb8 loads
R12 via slot 0x64df4a0, whose R_X86_64_RELATIVE addend is 0x635de30.

The E8/E9 scan of .text checks candidates against Capstone decoding
from caller FDE starts. The [iterator](../RE-001-i3906-iterator-tag-loops/README.md)
calls at 0x2826721 after dividing the remaining span by 648. The
[staging routine](../RE-010-i3919-staged-entries/README.md) calls at
0x231beec and 0x231bf0f. At 0x2307f50 two apparent optional iterator
descriptors give calls at 0x2307f7d and 0x2307fb9. Each is conditional
on its first word. The later unwind path calls 0x2826700 at 0x2308036.
The other callers start at 0x236c710, 0x27058e0 and 0x2b7ee50.
See [census.json](census.json) for all ten sites and raw instruction bytes.

## Reconstruction and controls

[probe.rs](probe.rs) adapts the MIT paired layout of the iterator packet.
Exposing Rust slice drop glue directly in a four-unit library at opt-level
3 gives the target ordering of all four pointer loads before their shifts.
This resolves the 37 non-field differences of the earlier level-2 probe.
The earlier level-3 wrapper produced a 190-byte loop for a separate VA.
Those original comparisons stand. The new build changes the compilation
boundary and uses Option of Vec to model optional buffers.
The `--cfg cow` control emits the same body with Cow storage, so the
actual source type and the interpretation of the tags remain unknown.

The 252-byte STT_FUNC has 248 raw equal bytes and all 248 bytes equal
outside the one relocation. Two independent compilations give identical
containing objects. One FDE matches under the mask. The FDE instruction
streams agree after excluding CIE pointers, initial addresses and
trailing DW_CFA_nop padding. There is no LSDA. The verifier checks
one bit flip at each byte, rejects changed slot references independently,
and rejects a truncated body and mutated CFI. Doubling element width
to 64 preserves the 648-byte entry and 252-byte body. Only shift
immediates at +107, +150, +180 and +229 differ outside the field.
[bodies.bin](bodies.bin) stores unmodified compiler sections
in slice, wide, Cow, tuple, single iterator and long entry order.

## Two optional iterators at 0x2307f50

S3 row 17801 spans [0x2307f50, 0x2308049), FDE 0x10f39f0.
The sole direct call found is 0x236c917, after saving the exception
and passing RBX in RDI. Elsewhere the same caller tests R12 and R15
at 0x236c93a and 0x236c93f and repeats the span calculation using
RBX offsets (8, 24) and (40, 56). Both paths call the slice above.
These offsets, the null checks at offsets 0 and 32, and allocation
capacities at 16 and 48 support two adjacent optional Vec iterators.
The probe uses a tuple. This cannot distinguish the original enclosing
type or identify the first-party operation that owns it.

The first E8 at +45 lands in cleanup at +186 on unwind. After releasing
the first allocation if needed, the guard at +216 checks the second
descriptor before invoking 0x2826700. The second E8 at +105 has a
different landing pad at +148. The 36 LSDA bytes at 0x20da00 agree,
including alignment padding. The comparison checks FDE range, augmentation
length and CFI instructions without the relocated LSDA address.
The two resume calls resolve to 0x63f0a50 through a checked PLT import.
Four allocator references use the slot above and panic_in_cleanup
uses 0x64df4c0 pointing to 0x1680cab. All ten fields have addend -4
and width four. Direct calls use PLT32 and indirect calls use GOTPCREL.

The one-unit probe exposes drop pointers for the tuple, iterator and
slice. Disabling nounwind inference retains the exception paths and
deferring inlining keeps the second null check ahead of the helper call.
These are experimental flags. With them the 249-byte tuple matches
212 bytes raw and all 209 outside the fields. Extending the entry
to 656 bytes changes 14 non-field bytes in the division and scaling
constants. The only other masked match at 0x5b1aa80 uses 0x5948190
and 0x59cf3f0. It is excluded.

The tuple build emits a 121-byte iterator and a 190-byte slice where
the target has 68 and 252 bytes. Allowing nounwind inference reproduces
the already registered iterator at 0x2826700 with 60/68 raw and all
60 non-field bytes matching. The slice matches in the four-unit build
above. This establishes separate comparisons, leaving simultaneous
code generation open. The two new rust-core windows together match
460/501 raw and 457/457 outside 11 fields. No helper or twin is counted
again. All six configurations compile twice and the verifier compares
the containing objects. The source reference is 25c55fd3c2.

## Replay

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. The script uses the locked offline
tikv-jemallocator dependency of upper-struct-drop-glue and records build
arguments and input hashes. Neither node nor probe executes.

```sh
p=research/work-items/RE-001-node115-paired-entry-slice
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2776f90 --stop-address=0x277708c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2307f50 --stop-address=0x2308049 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Compare to [offline.log](offline.log). Refresh with `--generate`,
register with `--register` in the rust-core shard and run `make catalogue`.
Allocator internals, indirect callers, CIE linkage, other data, vtables
and whole-node identity remain open. Next test whether splitting the
paired-entry definition into a separate crate reproduces both paths
without changing the inlining flags between builds.
