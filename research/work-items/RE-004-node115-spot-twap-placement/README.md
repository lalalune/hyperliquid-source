# RE-004 #3908 — Spot TWAP key formatting and view placement

Assets, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `db7215915d`. The question is whether the six-byte excess in
each [earlier build](../RE-004-node115-spot-twap-compiled/README.md)
can be removed while preserving key formatting, unit conversion, error
paths and the distinction between the two divisor tables. Independent
MIT Rust probe. All addresses are ELF VAs with exclusive ends.

## Evidence

| View and complete FDE | Earlier size | New size | Raw equal | Relocation fields | Other differences |
| --- | ---: | ---: | ---: | ---: | ---: |
| Trigger 0x2a80cb0..0x2a8113f | 1173 | 1167 | 1039 | 32 | 0 |
| Running 0x2a81550..0x2a81a68 | 1310 | 1304 | 1154 | 38 | 0 |

The trigger has direct call sites at 0x229ce84, 0x2c2f4f7, 0x2d32c5f
and 0x2d36e42. The running sites are 0x229c9a6, 0x2c2f39d, 0x2d2e2d4,
0x2d30479 and 0x2d32c50. The [unit checker](../RE-004-node115-spot-twap-view-units/verify.py)
rescans .text for E8 displacements. Indirect callers remain open.
Both views take output, state and metadata pointers in RDI, RSI and RDX.

At 0x2a80e15 and 0x2a816be the format result is addressed through
rsp+128 and rsp+144. In the prior build these were rsp+88 and rsp+104.
Using std::fmt::format on each branch and consuming the resulting String
as bytes after the join reproduces both target slots. With just this
change the running view still starts its minutes multiply before the
notional conversion. At 0x2a818fd..0x2a81926 the target converts the
unsigned notional and divides by 100000000, then shifts and multiplies
for the division by 60000. The successful Rust probe computes rounded
milliseconds before evaluating the optional price and delays integer
division until after the notional field. This establishes one source
ordering that produces the instructions. Original source syntax is unknown.

## Implementation and comparison

`views.patch` changes only a temporary copy of the prior Rust probe.
`bodies.bin` contains the two unmodified STT_FUNC bodies in table order.
`census.json` records all raw differences, branches, fields, symbol
bindings, calls and unwind records. Each compiler PC32, GOTPCREL or
PLT32 field must be a four-byte displacement on a decoded RIP-relative
operand or direct call. Placement uses S + A - P and checks every byte.
The last byte of PURR/USDC uses the literal base with addend +4.
All other addends are -4. There is no stack translation, instruction
reordering or mask beyond the listed fields.

The initial single constant gave identical instruction bytes but required
one object symbol to bind to both 0x60d448 and 0x5ed748. Two statics in
one module still merged. Marking them used gave GOTPCREL loads. Separate
modules preserve two PC32 references. The checker enforces one binding
per symbol across both views and compares all 2048 bytes per table.
The full .text search outside relocation fields finds one further copy
of each shape at 0x51821b0 and 0x5182640. Their only destination changes
are two and three references respectively to a single identical table at
0x91b7c0. Neither copy receives credit here.

CIE bytes agree outside the personality reference. FDE ranges and CFI
programs agree, including the epilogue advance. CIE links, function and
LSDA pointers are checked separately from the programs. Both 32-byte
LSDAs agree with five intervals each. Token unwrap and decimal subtraction
errors have cleanup edges. Allocation and pair bounds failures do not.

## Reproduce

From the repository root with the vendored dependencies on Linux x86-64,
run the two offline Rust 1.95.0 ThinLTO builds and compare their saved
objects. The check script prints versions and input hashes. It does not
execute the captured node or the probe.

```sh
p=research/work-items/RE-004-node115-spot-twap-placement
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2a80cb0 --stop-address=0x2a8113f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2a81550 --stop-address=0x2a81a68 artifacts/node/115/hl-node
```

To regenerate the compact evidence, pass `--generate` to check.sh. To
register only these two windows, reuse the existing assets driver.

```sh
python3 -B -c 'import runpy,sys; sys.path.insert(0,sys.argv[1]); import census; runpy.run_path(str(census.SIBLING/"register.py"))' "$p"
make catalogue
make verify catalogue-check
```

## Results and limitations

Each of 2,471 low-bit source changes, 70 moved bindings and two shortened
symbols is rejected. The existing static instruction model checks 2,078
cases on the target and placed probe, including 780 successes per view,
272 pair bounds, 160 missing token, 84 decimal subtraction and two
allocation failures. All 20 behavioral mutations change an outcome.
The model reaches 244/255 and 264/275 instructions. See offline.log and
the replay section of census.json. The matching code makes this replay
a control on the bindings and fixture model. It does not independently prove Rust
semantics.

Both windows are relocation-qualified. Neither is raw-equal. The lookup
at 0x3c087b0 remains an opaque ABI boundary in the probe. Formatter and
callback implementations, allocation, panic and unwind routines, dynamic
binding and personality identity remain open. The three diagnostic
Locations differ in source coordinates. No local vtable operand appears.
No component denominator, identity gate or whole-ELF claim. Next check
whether the caller at 0x2d32af0 can use both rebuilt views with the same
metadata and output layout.
