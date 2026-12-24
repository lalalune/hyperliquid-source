# RE-001 · Separating instruction scheduling from optional capacity checks

Foundation #3906, rust-alloc. Linux x86-64 hl-node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question

The [optional capacity experiment](../optional-capacity/) explains a NEG,
JO and JAE sequence for byte buffers. With larger elements the default
level 2 build reproduces that guard but still differs outside relocation
fields. Is a layout change needed to account for the order of the loads
and size calculations?

The target-informed [Rust probe](probe.rs) reuses the sized allocator
and fixes vector placement with repr(C). It does not reorder any emitted
bytes. Four builds keep the source, target, ThinLTO settings and codegen
unit count fixed. The verifier extracts complete compiler sections before
linking. It compares the default level 2 build with two LLVM schedules
selected before register allocation and a default level 3 build.

| FDE start | Model | First and second capacity offsets | Strides | Bytes | Direct calls |
| --- | --- | --- | --- | ---: | ---: |
| 0x2c934a0 | Prefix | 72, 96 | 72, 32 | 66 | 2 |
| 0x562d2a0 | Prefix | 72, 96 | 72, 32 | 66 | 4 |
| 0x2dda040 | Direct | 0, 24 | 72, 32 | 65 | 4 |
| 0x5946910 | Direct3 | 0, 24 | 72, 32 | 60 | 4 |
| 0x2ed8e80 | Both | 0, 24 | 40, 16 | 60 | 1 |

## What changes

At level 2 the default scheduler places the RDI pointer load after SHL
and LEA for the first allocation and after SHL for the second. In all
three models, -Cllvm-args=-pre-RA-sched=list-burr moves the loads ahead
of these operations. Each load reads through RBX and leaves the size
registers and flags unchanged. The verifier checks the two rotations,
the entire decoded instruction inventory, relocation records and extents.
The default sections fail even with the relocation mask. The list-ilp
schedule produces the same bytes and relocations as list-burr.

Direct3 is the same Direct source at level 3. JLE replaces the two
branches following NEG, shortening the body by five bytes. Under the
model's nonnegative capacity and signed-minimum sentinel invariant, both
forms skip zero and the absent case. The ordinary Both pair has no
sentinel and still uses JE at level 3. The two 60-byte targets are
distinguished by their size calculations and branch conditions.

The two Prefix copies receive R13 at all six observed E8 sites. The
remaining nine calls pass stack addresses. The scan decodes from indexed
FDE starts and does not establish indirect callers. The stride choices
and prefix length were inferred from the target. Exact field types,
owner identities and the original compiler settings remain unresolved.

## Accounting and replay

Four unplaced sections occupy 251 bytes. Five complete FDEs contribute
317 compared bytes with 282 equal raw positions including five coincident
field bytes. All 277 non-field bytes agree. Zero raw-equal functions,
five relocation-qualified only, zero unmatched in this selection. The
alternative builds receive no additional credit.

All ten GOTPCREL fields for _rjem_sdallocx have addend -4 and retain
their four zero bytes. Linked calls and jumps reach slot 0x64df4a0
with RELATIVE addend 0x635de30. Each one-bit field mutation survives
masking and fails slot validation. Each of 13 mutated branch displacements
breaks qualification. No captured code runs and no gate is advanced.

From the repository root with the indexed artifact, Capstone 5.0.7 and
rustc 1.95.0 with the Linux x86-64 standard library installed, run

```sh
p=$y
python3 "\$p/verify.py" > /tmp/stride-scheduling-115.log
cmp "\$p/offline.log" /tmp/stride-scheduling-115.log
python3 -m unittest discover -s tests -p test_foundation_stride_scheduling_115.py
python3 tools/byte_window_overlaps.py
```

Use --emit only to regenerate the archive, records, shard and hash pins.

2026-12-24 owner fix (RE-002-node115-core-owner-corrections-8): verify.py now tags windows whose compiled symbol is core::ptr::drop_in_place glue rust-core (registry rule, RE-002-node115-alloc-owner-corrections-4) instead of rust-alloc. verify.py --emit was rerun: only the shard tags changed; records, bodies and offline.log are byte-identical.
