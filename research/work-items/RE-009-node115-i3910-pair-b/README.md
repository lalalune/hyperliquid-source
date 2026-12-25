# RE-009 · #3910 · Exception metadata for five storage snapshot destructors

- Component `storage`, Linux x86-64 node #115, `artifacts/node/115/hl-node`
- SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Tested checkout and source revision `83bb201e3d9b90e3a98fbcd76d7cc39c9759cc40`. The two registry shards and RE-009 inputs also agree with local main `ba795cb0008e1b81050d2b19c43dc3b44dfcd76b`.
- Static observation with explicit placement assumptions. No gate or registry change.

Can one Rust build reproduce the complete exception tables, including the call ranges that
select cleanup versus panic during cleanup, and the frame records that point to them?
[Wave 2](../RE-009-i3910-storage-snapshot-drops-wave2/README.md) measured code.
[Vector cleanup](../RE-009-i3910-a-snapshot-vectors/README.md) checked trimmed CFI and
24 LSDA bytes for vector helpers. [Third-vector unwind](../RE-009-node115-snapshot-third-vector-unwind/README.md)
traced a landing path. Here the output covers both outer selectors, both vector helpers
and the recursive record together, including terminal bytes, CIE linkage and personality.

## Reproduce

From the repository root on Linux x86-64 with installed rustc +1.95.0 (59807616e,
LLVM 22.1.2), Python 3.14.10 standard library and GNU binutils 2.47, run

```sh
p=research/work-items/RE-009-node115-i3910-pair-b
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier pins both wave 2 Rust files, compiles them twice serially in fresh
directories under ignored `work/i3910-pair-b/` and compares [records.json](records.json)
exactly. `--record` generated that file. No Cargo graph or external crates. The
commands in `build()` use edition 2024, opt-level 3, checked overflow, one CPU,
ThinLTO, 16 codegen units and a single linker thread. Both ET_REL objects
used for comparisons repeated byte for byte. Neither executable runs. The
negative build in [validation.log](validation.log) used the same flags with
`-Ccodegen-units=1` for the binary and output `work/i3910-pair-b/thin/probe`.
Both outer functions shrank to 187 bytes and failed the 952-byte extent check.

## Evidence

Change types: non-ui

Test results: [Offline log](validation.log) contains the two-build check, input hash,
tool versions and controls. Repository-wide checks belong to the coordinator.

Proof of change: [Raw comparisons](records.json) show 260/260 exception section
bytes equal directly from the compiler, plus 520/520 frame bytes after placement.
All coordinates below are ELF VAs, ends exclusive. In this ELF the three unwind
sections have VA equal to file offset. Subtract 0x1000 for .text.

| Rust projection | .text interval | FDE | LSDA | LSDA bytes | Rows |
|---|---|---|---|---:|---:|
| Swap208 | 0x24a9b70..0x24a9f28 | 0x1113b84 | 0x2200fc | 88 | 13 |
| Swap200 | 0x24aa210..0x24aa5c8 | 0x1113cec | 0x2201b4 | 88 | 13 |
| Vec of Elem208 | 0x24ab0b0..0x24ab17a | 0x1113fec | 0x220338 | 28 | 3 |
| Vec of Elem200 | 0x24ab350..0x24ab41a | 0x11140bc | 0x22038c | 28 | 3 |
| Node168 | 0x230af10..0x230b039 | 0x10f4098 | 0x20dcd0 | 28 | 3 |

Runtime logs: [validation.log](validation.log) records 3,385 distinct byte positions
tested by low-bit changes after placement and six separate corruption tests. These
include changing the compiler relocation symbol and redirecting a target FDE to
its sibling's identical table. Target mutations use private copy-on-write pages.

For each outer function the five calls to Node168 at offsets +4f, +8f, +fe,
+15e and +1ef select cleanup pads +332, +294, +28a, +283 and +224 respectively
(hex). In particular 0x24aa3ff selects 0x24aa434. The calls at +30a, +316 and
+39d instead reach the corresponding vector helper. Their action 1 pads at
+320, +326 and +3ac call through 0x64df4c0. Both vector loops select +73
for the call at +2e and +c4 for +8b. Recursive calls at +60 and +d0 select
+b7 and +123. All action 1 pads coincide with compiler `panic_in_cleanup`
references. The signed filter is -1 (`7f 00`). This describes dispatch if a
call unwinds. It does not establish that the callee throws.

In the records, `sites` gives [start, exclusive end, pad, action] as decimal offsets.
`edges` gives [instruction offset, mnemonic, relocation kind, symbol, addend,
destination VA, zero-based row]. Null means uncovered, distinct from a zero pad.
Lookup uses return PC minus one. Each nonzero pad is an objdump instruction boundary.

## Implementation and comparison

The verifier pairs compiler STT_FUNCs with `fp-storage` and `storage-a-snapshot-vectors`
by shape, checks both registry target hashes and extents, and checks the five
.eh_frame_hdr rows against the actual FDEs. The .gcc_except_table lengths come
from the corresponding unrelocated compiler sections, including the bytes after
the type table base. It compares every byte. No masks or padding removal.

| Scope | Equal before placement | Equal after placement |
|---|---:|---:|
| Five LSDAs | 260/260 | 260/260 |
| Five FDEs | 433/488 | 488/488 |
| Shared zPLR CIE counted once | 28/32 | 32/32 |
| Existing code anchors, separate | 2,317/2,605 | 2,605/2,605 |

`fields` records each computed 32-bit value by decimal offset. The FDE +4
backlink is relative to the shared CIE at 0x103d604. PC32 relocations at +8
and +17 encode text and LSDA VA minus field VA. The CIE +19 PC32 references
DW.ref.rust_eh_personality. Its R_X86_64_64 symbol corresponds to the target
RELATIVE slot 0x64efa28 → [0x5cad7b0](../RE-002-node115-std-vtable-link/linked-comparison.json).
The 75 code fields use PLT32 or GOTPCREL with addend -4. In addition to the
mapped functions, they bind allocator and panic slots 0x64df4a0 → 0x635de30
and 0x64df4c0 → 0x1680cab, plus _Unwind_Resume at 0x63f0a50 through the
JUMP_SLOT at 0x64ee178. Index, stub and dynamic records earn no extra bytes.

## Results and limitations

All five tables and their frames match under the declared #115 layout.
Placement uses observed VAs. Independent linker layout, original Rust types,
the shim's allocator behavior, external helper implementations, callers outside
these windows and whole-ELF identity remain open. No new code credit. Next
check which enclosing ring cleanup call sites enter these two outer selectors
and which remaining spans they release on unwind.
