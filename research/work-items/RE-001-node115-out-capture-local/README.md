# RE-001 #3929 — Two local copies of the outbound receiver capture cleanup

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 474b096195. Foundation allocation, rust-core dependency.
Two empty-attribution S3 ledger entries. All addresses are ELF VAs.
Static analysis only. No gate claim.

## Evidence

The [out_recver model](../RE-001-node115-foundation-out-capture/)
built a 662-byte function for 0x5a4e800. Its control build without
forced imports produced 667 bytes. This packet checks that control
against two different FDEs. [windows.json](windows.json) contains
the target bytes, FDEs, field offsets, symbols, addends, destinations,
CFI and exception tables. [body.bin](body.bin) is the linked Rust
STT_FUNC from two builds with identical function bytes.

| Interval, end exclusive | Caller FDE starts | Call sites | Raw | Outside fields |
| --- | --- | --- | ---: | ---: |
| 0x2ab60f0..0x2ab638b | 0x2aa1170, 0x2af0660 | 0x2aa11a7, 0x2aa1445, 0x2af3e97 | 567/667 | 563/563 |
| 0x2c9b240..0x2c9b4db | 0x2c8d400, 0x2cbbbe0 | 0x2c8d437, 0x2c8d6d5, 0x2cbf443 | 567/667 | 563/563 |

The second caller in each row also constructs the
[three-listener consensus task](../RE-001-node115-consensus-task-drop/).
Both cleanups write zeros at +0xd8 and +0xc8 then copy from
0x457d30 and 0x457d20, leaving one followed by 31 zero bytes.
The first three shared releases use +0xc0, +0xa0, +0xa8. A call
for +0x60 precedes the +0xb0 release. The +0x10 tree drain calls
0x2447f90. The alternate cleanup uses 0x246e3a0.

Exactly these two complete FDEs match outside 26 four-byte fields.
Seven field bindings differ between them. The +0x60 calls at field
offsets 158 and 536 select 0x2ac1ea0 or 0x2ca5710. The +0x28 group
at 231 and 594 selects 0x2ab6020 or 0x2c9b0e0. The +0x88 group at
363 and 620 selects 0x2ac1fb0 or 0x2ca5960. The pair cleanup at
585 selects 0x2ab5540 or 0x2c9aa20. One source body is shared by
the two disjoint target placements. No independent second source
or additional credit for 0x5a4e800.

## Inference and limits

Reuse the MIT guard-based Capture and shared Arc payloads from
bad123c8d3, with the build and comparator adapted from that packet.
The release order, data and helper relationships support compiler
drop glue for the same layout in distinct codegen contexts. The
original declaration, enclosing type, buffer purpose and actual
compiler options remain unknown.

The comparator checks PC32 constants, PLT32 calls, GOTPCREL slots
and their RELATIVE addends, and the unwind PLT. The two 55-byte CFI
programs and 88-byte LSDAs match the build. Each placement rejects
the sibling bindings, the 662-byte variant, a one-byte shortening
and extension, a shortened constant and all 667 code and 32 data
low-bit changes. Bindings were read from #115. They do not predict
link placement.

The [log](offline.log) records helper diagnostics. Four Arc
finalizers differ in length. The counted sender is 236 versus 270
bytes and the three-Arc group 143 versus 148. The 938-byte tree
iterator has 766 differences outside fields. The remaining equal
helper comparisons lack transitive closure. No helper, vtable,
other data, CIE/personality, behavior or whole-ELF credit. Next
compare the sender specializations against the consensus task model.

## Reproduce

From the repository root on Linux x86-64, Python 3.12, Capstone 5,
pyelftools 0.33, rustc 1.95.0, locked offline Cargo dependencies.
The script builds twice with ThinLTO, 16 main codegen units,
overflow checks disabled, cold callsite threshold 75 and linker
relocations retained. No probe executable is run.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-out-capture-local
bash "$d/build.sh"
python3 -B "$d/check.py" | diff -u "$d/offline.log" -
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2ab60f0 --stop-address=0x2ab638b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2c9b240 --stop-address=0x2c9b4db artifacts/node/115/hl-node
```

Use `--write` on the checker to regenerate the compiled body and
comparison record. Use `--register` then `make catalogue` for the
two placements.
