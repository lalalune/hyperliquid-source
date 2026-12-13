# RE-010 · Exchange outcome conversion and address insertion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Can the five conversions found in the [status](../RE-010-node115-exchange-outcome/)
and [carrier](../RE-010-node115-exchange-outcome-carriers/) studies share
one independently compiled Rust implementation? Does the affected-address
set still agree after several levels of splits? This packet adds five
complete FDE comparisons to `research/byte-windows.json` and updates the two
census tests. The previous 153 differing bytes in each 173-byte trial
remain recorded in [negative.json](../RE-010-node115-exchange-outcome/negative.json).

## Observations

| FDE, exclusive end | Direct call | Condition for rejection | Destination set | Raw equal |
| --- | --- | --- | --- | --- |
| 0x2c26590..0x2c267a9 | 0x22e9eb3 | word 0x1a3 | +0xb78 | 521/537 |
| 0x2c267b0..0x2c269a6 | 0x22e9a72 | dword 3 | +0xb78 | 486/502 |
| 0x2c269b0..0x2c26b7a | 0x283be27 | CL differs from 0x25 | +0xb78 | 442/458 |
| 0x555d0a0..0x555d14d | 0x567d0a7 | CL differs from 0x25 | +0xb78 | 163/173 |
| 0x555d150..0x555d1fd | 0x567da97 | CL differs from 0x25 | +0x16e8 | 163/173 |

Rejection writes one at owner +0x2a8, then reports 4 via slot 0x64e4ea8
to 0x4524e40. Both 0x644d798 and 0x64aa4e8 identify impl_outcome.rs
line 355, column 50. Only input tag one with a nonzero 20-byte address
reaches insertion. The first three functions search inline and pass a
vacancy to 0x26dc590. The last two pass a scratch address to 0x51d3200.
The latter returns AL one for a duplicate, zero for a new address.

The first conversion writes a 16-byte discriminant, one on rejection and
zero otherwise. At +16 it writes error 0x155 or preserves the entire
112-byte operation. The second conversion returns error 0x155 or success
0x1a2 with the 80-byte preparation at +8. The remaining three write just
the live reply word, 0x155 or 0x1a2. The [probe](conversion.rs) models
these stores with little-endian bytes, a unit-valued BTreeMap and two
owner offsets. Its padding, scratch-key consumption and Rust names are
local choices. Only observed live fields are compared.

## Evidence

Change type — non-UI. From the repository root with rustc 1.95.0 and
local dependencies for the earlier exchange comparisons, run

```sh
python3 -B research/work-items/RE-010-node115-exchange-outcome-layout/verify.py
python3 -B research/work-items/RE-010-node115-exchange-outcome/verify.py
python3 -B research/work-items/RE-010-node115-exchange-outcome/identity.py
python3 -B research/work-items/RE-010-node115-exchange-outcome-carriers/verify.py
(cd research/work-items/RE-010-node115-exchange-outcome-layout && sha256sum -c MANIFEST.sha256)
```

Proof of change — [verify.py](verify.py) builds twice with one codegen
unit, optimization level 3, overflow checks, PIE and Rust 2021. It
compares the object member of each rlib to the object emitted alongside
it. The [driver](compare.rs) links the first rlib. The [bindings](bindings.json)
record original bytes, [rebuilt bodies](rebuilt.hex), hashes and the 18
four-byte PC32, PLT32 or GOTPCREL displacements. All instructions outside
those fields agree, 1,771/1,771 bytes, with 1,775/1,843 equal before masking.
The verifier checks each destination, opcode and relocation independently.
The first three import memcmp through 0x64dfb50.

Test results — [replay](replay.json) records 7,637 agreeing conversions
and the hashes of the streams regenerated under
`work/exchange115/outcome-layout/`. The [report stub](diagnostic.rs)
records the code and count. The interpreter additionally checks the
pause flag and prior set cardinality at report time. The earlier studies
compare the exchange crate separately. All 78 instruction and destination
mutations were detected.

Each of 0x51d3200 and 0x2c269b0 processes 680 ascending, 640 seeded random
and 330 repeated addresses in one initially empty tree. Both reach heights
0, 1, 2 and 3 at calls 1, 12, 89 and 628. At allocations, periodic checks
and completion the interpreter checks key order, occupancy, parent pointers,
child indices and reachability. Each final tree holds 1,320 keys in 174
leaves and 27 branches. Changing one to zero at 0x51d32c5 changes the
duplicate result while preserving length one. The Rust stream checks
duplicate status and length after each insertion.

[Offline logs](validation.txt) include the prior negative replay.
The rebuilt vacancy and insertion helpers have sizes 2,576 and 317 versus
277 and 547 in the image. Their identities, diagnostic implementation,
allocator, copying primitives, original type names, link layout and
complete exchange identity remain open. No captured binary is run.
