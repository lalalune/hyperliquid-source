# RE-010 #3924 · Six family endpoints at 0x4200d90

Action-dispatch, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 309c0192a0. Static analysis using ELF virtual addresses.
The [previous joint link](../RE-010-i3924-linked-special-addresses/)
had a 248-byte candidate for a 249-byte FDE. All six table entries
differed. Here a separate Rust build gives the full extent and matches
the code and adjacent 24-byte table after linking.

## Evidence

* The jump at 0x42009bd reaches 0x4200d90..0x4200e89 (exclusive).
  With the code, table and memcmp GOT bases fixed by [range.ld](range.ld),
  rust-lld reproduces all four operands. PC32 fields at +32 and +65
  reach 0x7c75c0. GOTPCREL fields at +205 and +228 reach 0x64dfb50,
  a GLOB_DAT import of memcmp in both images. No masks or patched bytes.
* All six signed offsets at 0x7c75c0..0x7c75d8 agree. Their destinations
  relative to entry are 0x75, 0x4e, 0x69, 0x6d, 0x65 and 0x71.
  Each is an instruction boundary and follows from its own linker
  relocation. The two bit tests take family 4 directly to the 1..2000
  case. Its table arm 0x4200df5 and jump 0x4200df7 remain unvisited.
* The new [Rust variant](range.rs) computes the lower endpoint first
  and copies it into a range with the upper endpoint in place.
  The upper helper takes the family while the lower helper takes the
  prefix. These are sufficient build conditions. The source structure
  and original types remain uncertain.
* Declaring the range before the lower endpoint gives 233/249 raw
  object bytes and 249/249 raw linked bytes. Declaring it immediately
  after that endpoint instead (the `--cfg late_range` control) gives
  226/249 and 242/249. In the node at
  +137 the eight-byte store of zero to rsp+45 precedes the four-byte
  store of zero to rsp+52. The control reverses those two instructions.
  Both clear the same eleven bytes, overlapping on rsp+52. Neither
  intervenes between a write and a read. The instructions themselves
  agree in full when compared individually. The verifier requires
  this exact discrepancy. All other linked bytes agree. The CIE and
  range agree and the linked CFA program ends in four additional NOP
  bytes. No LSDA, personality or vtable is needed here.
* The [existing interpreter](../RE-010-node115-special-addresses/ranges.py)
  checks both bodies at seven boundaries per family, including a nonzero
  byte above the 64-bit index. It checks the ordered 20-byte inputs of
  both comparisons and the short circuit. It models memcmp after the
  verifier resolves its slot. The external library, global placement,
  unobserved callers and full component identity remain open.
  [Registration](census.py) counts only the early linked body from
  [bodies.bin](bodies.bin) in fp-action-dispatch. No data or gate
  credit. The addresses below count once across both experiments.

## Joint comparison

The [joint consumer](joint.rs) uses the same Family and key constructor
for five constant families, then tail-calls the general predicate for
P50. The constant-family path initializes the upper endpoint and writes
the lower prefix and index in place. The caller, fixed selector,
enumerator and predicate now have their target extents in one image.
An earlier trial sharing the general endpoint construction with all
five inlined paths gave a 658-byte caller, versus 690 in #115. Using
16 consumer units and ThinLTO also gave a 267-byte general predicate.
These build conditions are experimental, without a claim about the
original source or profile.

| ELF VA | Raw linked | Outside residual fields | Unwind comparison |
| --- | ---: | ---: | --- |
| 0x4200710 | 660/690 | 650/650 | equal |
| 0x42009d0 | 126/126 | 126/126 | equal |
| 0x4200a50 | 805/825 | 797/797 | CFA padding |
| 0x4200d90 | 243/249 | 241/241 | equal |

[The joint link](scoped.ld) places the compact GOT at the enumerator
slot 0x64e7140, so memcmp lands at 0x64e7148. Its node slot is 0x64dfb50.
The 19 remaining fields are 12 four-byte memcmp displacements and
seven four-byte vector displacements. [The driver](joint.py) reuses
the previous link's independent discovery of table, contiguous key,
enumerator slot and vector locations. It checks all 47 code fields
including the PLT32 jump at 0x42009be against the section symbol plus
addend. All 36 signed PC32 table cells and 23 inter-function alignment
bytes agree. The two dynamic relocations are the enumerator RELATIVE
and the memcmp GLOB_DAT. The version script localizes the probe symbols
so section GC can discard Rust startup. This check compares frame
programs, ranges, personalities and LSDA status, excluding absolute
frame placement. All four body extents, 144 table bytes and padding
reject 2,057 single-bit changes per build. See [joint.json](joint.json)
and [joint.log](joint.log). No extra registration for the joint build.
Next resolve placement of the two GOT entries in a larger linked image.

## Replay

From repository root on Linux x86-64 with Rust 1.95.0, bundled rust-lld,
Python 3.12, pyelftools 0.33 and Capstone 5.0.7. The driver builds both variants twice
with Rust 2021, opt-level 3 and checked overflow, retaining relocations
and disabling linker relaxation. [Records](census.json) retain object,
linked and node bytes, decoded fields, both tables, frames and traces.
Each run rejects one bit change per linked code or table byte and both
extent errors of one byte. No ELF under comparison is executed.
For the joint build the driver compiles keys as an rlib and the
consumer as a binary object with one codegen unit each and LTO off.
It uses the same target toolchain and linker settings, reusing the
existing fixed selector and lookup modules. Both fresh builds must
agree on the full record.

```sh
p=research/work-items/RE-010-i3924-range-endpoints
python3 -B -m unittest -v tests.test_action_dispatch_fixed_range_115 tests.test_action_dispatch_special_addresses_115
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
python3 -B "$p/joint.py" | cmp - "$p/joint.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
