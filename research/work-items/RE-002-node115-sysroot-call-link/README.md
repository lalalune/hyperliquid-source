# RE-002 · Rust sysroot calls and static data

The [linked comparison](linked-comparison.json) covers 103 complete FDEs
in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [reconstructed source](linked-code.bin) agrees at all 21,108 bytes
with no masked fields. This is Foundation dependency evidence at baseline
`1be086991fa0c2cfed7c72961074473ba3140f56`.

| Published Rust crate | Independent FDEs | Equal before | Equal after |
| --- | ---: | ---: | ---: |
| alloc | 4 | 546 | 572 |
| core | 42 | 8,036 | 8,480 |
| std | 57 | 11,415 | 12,056 |
| Total | 103 | 19,997 | 21,108 |

## Reconstructing the bindings

The [replay](rebuild.py) reads the published Rust 1.95.0 libraries
from the x86_64-unknown-linux-gnu sysroot. Each rlib must match the SHA-256
in the [original census](../RE-002-node115-std-census/census.json).
The replay parses the recorded archive member's ELF sections and symbols,
including unnamed section references and the value and size of local
data symbols. Each function must occupy an entire compiler section of
the original hash with the same source relocation geometry. Existing
raw matches, compiler-builtins and the 14 sysroot IDs placed in the
[RawVec comparison](../RE-002-node115-rawvec-layout-link/README.md)
are outside this cohort.

* Named imported symbols use the ELF GLOB_DAT slots. For internal calls,
  the earlier sysroot records supply distinct function symbols and
  aliases. Further Rust names come from single-copy entries in the
  [ThinLTO census](../RE-002-node115-thinlto-std-vendor-census/census.json).
  The corresponding helper objects, target FDEs and earlier relocation
  comparisons are rechecked. Each GOT reference then uses the actual
  RELATIVE slot for its callee. The unwind PLT stub is resolved by its
  named jump slot. These are address witnesses. Their original partial
  comparisons remain separate from the linked caller results.
* Read-only data is identified by the entire compiler object payload.
  Constant-pool entry sizes and string terminators define anonymous
  entries in merged sections. The search accepts 8–2,048 bytes without
  source relocations and at most 32 exact copies in .rodata.
* A panic Location must have a 24-byte source section with one absolute
  pointer relocation. The replay follows it to the compiler source path
  and finds matching .data.rel.ro entries using the exact file length,
  line, column, relative pointer and complete path bytes.

The replay computes each displacement from the binding plus the compiler
addend minus the field VA. Across the 103 independent FDEs there are 177
GOTPCREL, 73 PC32 and 72 PLT32 fields. Two GOTPCREL fields use −5 and
the rest use −4. Every field starts at zero. No original target operand
supplies the value used in its reconstruction. Record IDs retain the
original hexadecimal FDE address suffix, output offset, size and digest.

## Finite comparisons and negative controls

Of 260 eligible entries, 140 lack a complete set of bindings within
the 256-candidate limit. Two single-placement predictions fail.
The SystemTime function at 0x5ca94e0 differs at offsets 57 and 58 in a
local data reference. The chroot closure at 0x5cad750 differs at offsets
9 and 10 in the chroot GOT reference. Both predicted hashes and all
differing positions are retained. Neither contributes byte credit.

A further 15 FDEs have one exact result each among 284 precomputed
trials in total. These [finite comparisons](finite-comparison.json)
use target equality to select the binding and stay outside the independent
count. The [separate search archive](finite-code.bin) reproduces 4,013
bytes, up from 3,683 initially equal positions. Redirecting the first
binding to another GOT slot causes all 103 independent and all 15 search
comparisons to fail, changing 349 and 50 positions respectively.

## Offline replay

```sh
packet=research/work-items/RE-002-node115-sysroot-call-link
python3 -B "$packet/rebuild.py"
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_thinlto_std_vendor_census_115 -v
```

The Rust instruction bytes retain the [Rust copyright](../RE-002-node115-std-census/rust-COPYRIGHT)
and [MIT license](../RE-002-node115-std-census/rust-LICENSE-MIT).
Two local replays using the digest-pinned rlibs agreed on these SHA-256
results. No captured program was executed. Other Rust specializations,
external library identities and full-ELF equivalence remain open.

```text
3640827d96640e850cd5d3241c4a2b445f15973bd514fe70bdf77f0c848d867c  linked-code.bin
c941c68736204f80931096fb9cd34324268e7ed7aa3920905bfa29098049a9d5  linked-comparison.json
1aeef9da16058dabfdcf14e22f40c757832552c15486b03651d1623400483852  finite-code.bin
21cd8a6505f6d45c0f3c1570ebc46ac1ce0963790ba6f14065775e656708ba94  finite-comparison.json
```
