# RE-005 #3907 · Can the deque and scalar link with distinct overflow records?

Component `serialization`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting source and reference commit `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
The shared checkout advanced to `fb4f397ddf1f5141c760ade4036d4f99407dc2b3`
during testing. The relevant harness, registry shards and comparison inputs
were unchanged. Only this MIT research packet and ignored `work/i3907-pair-a/`
are in scope.

## Evidence

Change types: non-ui

Proof of change: The [prior probe](../RE-005-ser-a-deque-size/) reproduced
the fixed instructions but shared one Rust panic Location across two bodies.
The [call-target audit](../RE-005-node115-serialization-call-target-closure/targets.tsv)
listed the deque and scalar as relocation-only. Both remain so in the checked
registry. Splitting the scalar into its own Rust module gives LLD two actual
Location sections to place. Seven direct calls, two LEAs and two GOT calls
now agree in one link. The layout is supplied. No target instructions or
displacement bytes enter the build.

Test results: Two fresh builds gave identical measured records. Default replay
reproduced [records.json](records.json) and [offline.log](offline.log). Both
compiled controls and 44 operand corruptions were detected. Repository-wide
make checks belong to the coordinator. Live PR status was unavailable offline.
No submission or registry edit.

Runtime logs: [offline.log](offline.log) records the pinned run. The JSON
contains unlinked and linked hex, compiler symbols and relocations, target
and linked FDEs, per-site bytes, dynamic bindings, registry hashes and
control differences. All addresses are ELF VAs, ends exclusive. Offsets
are decimal from function start, measured at the first operand byte.

| Complete FDE | Current registered bytes equal | New object equal | Fixed bytes equal | New linked bytes equal |
| --- | ---: | ---: | ---: | ---: |
| Deque 0x24e8860..0x24e8a78 | 519/536 | 519 | 516/516 | 536/536 |
| Four words 0x2788050..0x27880e7 | 151/151 | 139 | 135/135 | 151/151 |
| Ordered scalar 0x29360e0..0x293617b | 151/155 | 147 | 147/147 | 155/155 |
| Total | 821/842 | 805 | 798/798 | 842/842 |

The registry comparison reads the recorded original source slices from
`serialization-a-deque-size`, `fp-serialization` and `dep-vendored-crates-01`.
The deque is dependency-tagged under serialization, the scalar under foundation.
The first-party helper already matched. The checkout and cached origin/main
report 192 first-party serialization windows and 101,429 bytes. No additional
coverage, ownership or gate credit is requested.

### Observations

* The indexed caller 0x2702730..0x27027fd passes the second field at +32 via
  0x27027d1 (`e8 8a 60 de ff`) to 0x24e8860. The earlier 0x270277f call
  instead selects 0x24e82a0. Only this focused incoming path was checked.
* After the count at deque +45 goes to 0x29360e0, the row loop charges
  20 bytes, copies groups from +24 and +56 and calls 0x2788050 at operands
  +348 and +376. The helper's +34, +57, +80 and +103 all resolve to the
  same scalar. The final checked single-byte charge precedes the 96-byte
  step. These names describe the model. Original types are unresolved.
* Deque +526 and caller +195 select 0x643b688. Scalar +145 selects
  0x6440bd8. Each 24-byte Location has its own R_X86_64_RELATIVE to
  0x439c31, length 37, line 78, column 9. LLD merges the two path strings.
  Both +532 in the deque and +151 in the scalar reach GOT 0x64df520 with
  relative addend 0x1681da0. The linker script supplies that external
  panic symbol at a zero-size NOLOAD section. Its 25-byte target FDE
  was checked for extent only.
* The verifier follows each .eh_frame_hdr entry through the zR CIE and
  decoded FDE. Target FDE VAs in table order are 0xd1b2d4, 0xd58144 and
  0xd6f020. CIE, FDE size, range, augmentation and CFA bytes agree.
  CIE back-pointers and PC-relative frame starts use each image's layout.
  The capture's .text file offset is VA minus 0x1000.

## Implementation and comparison

[verify.py](verify.py) pins both MIT [harness](../RE-005-ser-a-deque-size/harness/)
sources, drops the unused jemalloc declaration and wraps the existing ordered
varint in a re-exported `compact` module. This preserves the model's explicit
`z_forks/bincode-fork/src/enc/write.rs` source coordinate. The compiler emits
a cross-unit reference to the deque Location and a local one from the scalar.
[layout.ld](layout.ld) places whole compiler sections by name and supplies
observed addresses. LLD creates the GOT and resolves the displacements.
There is no Cargo dependency or lockfile for this rustc-only experiment.

The object-only fixed-byte check excludes exactly eleven four-byte fields
from ELF RELA, seven PLT32, two PC32 and two GOTPCREL with addend -4.
Every placeholder must be zero. Linked comparison uses no masks. Of three
complete linked bodies, three are raw-equal, zero normalized-only and zero
unmatched. Changing one low bit in each of the 44 displacement bytes in
memory breaks independent Capstone destination checks.

With the scalar at crate root and InlineAddr moved to the library, all
842 object bytes stay identical. Only one Location survives. Scalar LEA
0x293616e now targets 0x643b688 and offsets 145–146 become `13 55`
instead of `63 aa`. A three-unit build of the split source also moves
the row advance ahead of the final charge at deque offsets 408–416.
Exploratory inline and partition variants gave 530–553 byte deque bodies.
Only the two specified controls are retained for replay.

## Reproduce

Run from the repository root on Linux x86-64. Recorded with Python 3.14.10,
Capstone 5.0.7, rustc 1.95.0 (59807616e), bundled LLD 22.1.2 and GNU
binutils 2.47 for inspection. Builds run sequentially using edition 2021,
-O, checked overflow, v0 mangling, two consumer codegen units except the
three-unit control, and one LLVM/linker thread. Exact rustc and LLD
arguments are in `build()`. The initial export used `--record`.
No capture or probe is executed.

~~~sh
p=research/work-items/RE-005-node115-i3907-pair-a
w=work/i3907-pair-a
mkdir -p "$w"
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > "$w/replay.log" && cmp "$p/offline.log" "$w/replay.log"
~~~

## Results and limitations

This is a conditional link of three existing windows. The compiler partition
is one sufficient arrangement. Original module boundaries, global placement,
panic implementation, other callers, runtime behavior and full identity
remain open. No vtable participates in the selected calls. Next test whether
the sibling deque at 0x24e82a0 and both caller branches retain these bindings
in the same link.
