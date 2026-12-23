# RE-010 #3924 · Which method initializes the HIP3 gate fallback?

Action-dispatch on Linux x86-64 node #115. All coordinates are ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 527778d0d6 plus the [lookup build](../RE-010-i3924-class-lookup-chain/)
from b8bd34fd0e. Static comparison. No new windows or gate change.

## Evidence

The [previous link](../RE-010-i3924-lazy-class-fallback/) found two
identical 93-byte method bodies before relocation. Only the second
method is selected by this call. The [router adapter](../RE-010-node115-set-sub-deployers-adapter/)
identifies arm 68 at 0x55fba68 and 0x55fa998. The first gate passes
state +0x14d8 and the second +0x968 to the same get at 0x4ef4480.
After that call, both test the word at +64 of the static resolved
through 0x64e71a8. Its initial file value is 3.

* At gate +117 RCX gets the table at 0x64aa698. ESI gets 1 at +136.
  Both calls at +144 use slot 0x64df9f0. Its RELATIVE addend is
  0x5c87d50. The symbol on the two caller objects exactly matches
  the rustc 1.95.0 libstd definition of the futex Once method.
* At 0x5c87d61 the function saves RCX at rbp-0x50. ESI selects the
  force path at 0x5c87d74. With state 3 and a successful compare and
  exchange at 0x5c87d93, the code writes a false poison flag at
  rbp-0x3c, restores the saved table to RAX at 0x5c87e40 and calls
  through +32 at 0x5c87e44 (ff 50 20). The table's +32 reference
  is to 0x5613900. The +24 shim at 0x561fc40 is a distinct entry.
  Neither a zero on-disk pointer nor an unlinked body distinguishes them.
* The selected method consumes the closure pointer and checks the
  flag at RSI+4. The call at +32 goes through the first word of
  0x64fd9b0. Its relocation selects 0x3d1e770. This keeps the
  [earlier class zero finding](../RE-010-i3924-lazy-class-fallback/)
  tied to the initializer that runs on the successful cold path.
  The callback is inside Once's LSDA range [232,247) with cleanup
  at +492. No claim about live contention or execution.

## Implementation and comparison

[link.py](link.py) uses the joint gate and lookup Rust probe. It
adds [one accessor](accessor.rs) to the row crate, builds that crate
in one codegen unit and links the two gates, map chain, table,
methods and initializer together using rust-lld. This changes the
initializer FDE from 24 bytes to 20 by changing the preceding frame
layout. The original code remains identical. The accessor is a
build control with no claimed node address. No frame is trimmed.

| FDE, end exclusive | Ordinary link equal | Sparse placement equal | Frame VA |
| --- | ---: | ---: | --- |
| 0x3d1e770..0x3d1e79b | 43/43 | 43/43 | 0xe5890c |
| 0x52562e0..0x52563d8 | 238/248 | 248/248 | 0xf64248 |
| 0x52563e0..0x52564d8 | 238/248 | 248/248 | 0xf64294 |
| 0x5613900..0x561395d | 88/93 | 93/93 | 0xf877a0 |
| 0x561fc40..0x561fc9d | 89/93 | 93/93 | 0xf8889c |
| 0x5c87d50..0x5c87f6c | external | 540/540 | 0x13ccad4 |

The ordinary link has 696/725 equal bytes. Its only differences are
the Once and two success calls in each gate and two panic calls per
method. The linker discards unwind sections. Separately the verifier
uses the ET_REL inputs, including the installed libstd member, with
sparse layout constraints. It applies 30 signed four-byte text fields
as destination minus field VA minus four. Every object field starts
at zero. No masking. [records.json](records.json) preserves ordinary
link output, all resolved fields and sparse bytes, including the
[std table link](../RE-002-node115-std-table-link/) bindings. The
four PC32 switch cells use their actual compiler addends. The table
at 0x947eac and poison message at 0x949565 both compare in full.

The six functions yield 1,265/1,265 equal bytes under these constraints.
The comparator checks 13 complete dynamic relocation records, including
GLOB_DAT for syscall and __errno_location. It checks six FDEs (296
bytes), two CIEs (56), six header rows (48) and the 24-byte exception
section including three padding bytes. Each frame is placed from its
physical predecessor and checked against the next frame and the index.
The Once CIE uses cell 0x64efa28 for 0x5cad7b0. The LSDA VA 0x3ff368
is an input. Two builds reject 2,360 single-byte changes each and 30
wrong destinations each, including exchanging the two continuations.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, pyelftools
0.33, GNU ar and rustc 1.95.0 (59807616e). The sibling build uses the
offline locked IndexMap 2.10.0 probe, three Cargo jobs, optimization
level 3, overflow checks, ThinLTO and 16 codegen units. Both linker
scripts come from the cited packets. Only the independent Rust unit
tests run. See [offline.log](offline.log).

```sh
p=research/work-items/RE-010-i3924-gate-once
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/link.py" | cmp - "$p/offline.log"
python3 -B -m unittest tests.test_action_dispatch_class_gate_115 tests.test_action_dispatch_class_gated_wrappers_115 tests.test_unwind_comparison_115
make verify catalogue-check
```

This is conditional placement, with [the shared map chain](../RE-010-i3924-class-placement/)
counted separately. At +206 and +223 the probes model call boundaries.
The payload clone 0x5201f30 and recording and timed dispatchers
0x55aca20 and 0x55b2720 are prior layout inputs with verified extents.
Their implementations, external panic bodies, OS calls, surrounding
layout and full component identity remain open. Next compare the
6,304-byte payload clone and its nested tables.
