# RE-015 • Issue #3909 • Two STATIC_CONFIG consumers outside the constants span

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9d950e353. All addresses below are original ELF virtual addresses.
No captured binary or compiled probe was executed.

## Observations

The [direct references](xrefs.json) are pairs of containing FDE start and
instruction address. GNU objdump 2.42 scans .text for RIP-relative operands
at the 18 selected roots in verify.py. There are 213 distinct loads of
0x64e0918 in 188 FDEs. The two smallest are the previously characterized
[scheduled factor](../RE-015-scheduled-observer-115/) and
[scratch-name pair](../RE-015-node115-scratch-name-pair/).
Both read the guard at +0x50, enter the same Once slow path on nonzero,
then load the name byte at +0x48. The first loads the binary64 table
entry without a local bounds check. The second returns 2 in AL and a
boolean in DL, false only for tags 62 and 63 among the 79 valid names.

The sole factor-table reference is 0x15474e7. The name descriptor array
at 0x63f8788 has three references (0x14c06e2, 0x14c1007, 0x14c1add).
The other at 0x6410ce8 has one (0x1774947). The two references to
aws_name.rs 213:29 at 0x6411208 are in 0x2e11b00..0x2e13c3a.
This scan does not identify address arithmetic via other base pointers,
indirect dispatch, FDE-less code ownership or all inlined constants.

## Reconstruction and comparison

The probe takes function pointers to the actual src/global-constants
accessors. The 79 entries are computed from the independently authored
enum mapping at compile time. Calling the existing match expression
directly in a preliminary probe emitted a range test and partial table.
The full array indexed by a valid Rust enum removes that additional path.

| FDE | Bytes equal before | Fields placed | Bytes equal after |
| --- | ---: | ---: | ---: |
| 0x15474d0..0x1547529 | 69/89 | 5 | 89/89 |
| 0x1568d80..0x1568dd6 | 70/86 | 4 | 86/86 |

Before comparing the two .text ranges, verify.py binds the following from
compiler sections, independent prior evidence and ELF data.

* Follow unique RELATIVE references backward from the matched initializer
  0x17785f0 to the 88-byte cell at 0x64f06c0 and GOT slot 0x64e0918.
  Check the compiler cell storage and its absolute initializer relocation.
* Both vtable methods match the raw compiler hash in the
  [original placements](../RE-015-i3909-cgu-reloc-placements/).
  Unique RELATIVE references to 0x1774c80 and 0x1774bf0 at offsets 24
  and 32 select 0x6411220. Check all 40 storage bytes and the adjacent
  24-byte Location at 0x6411248 including the rustc path and 219:20.
* Require one occurrence of the complete compiler-generated 632-byte
  table in .rodata. Bind the exact Once::call symbol from the
  [external slots](../RE-002-node115-thinlto-external-slots-link/)
  and check 0x64df9f0 resolves to 0x5c87d50.

Apply the compiler's PC32 and GOTPCREL fields using S + A − P. No masks.
Retain [compiler output](source.bin), [placed code](linked.bin) and
[records](records.json). Both CIEs and both linked FDEs match without
padding changes. Neither has an LSDA. Every +8 destination shift and
each of 175 one-bit mutations at successive byte offsets fails.
The imported initializer address uses its existing binding. This probe's
StaticConfig::load body is outside the match claim. The other 186
referencing FDEs are candidates for further analysis, with no component
ownership inferred. No whole-component denominator or gate change.

## Offline replay

Use Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42,
rustc 1.95.0 (59807616e), the locked Cargo cache, and the repository
root. The probe specifies edition 2021, release opt-level 3, ThinLTO,
overflow checks and tikv-jemallocator 0.6.0. The verifier preserves
compiler objects with -Csave-temps in a temporary build directory.

```sh
p=research/work-items/RE-015-node115-constants-lazy-selectors
CARGO_BUILD_JOBS=8 python3 -B "$p/verify.py"
python3 -B -m unittest tests.test_constants_lazy_selectors_115 -v
cargo test --locked --offline --manifest-path src/global-constants/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
