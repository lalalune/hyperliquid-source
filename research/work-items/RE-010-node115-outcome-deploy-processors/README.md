# RE-010 #3924 · OutcomeDeploy handlers, arm 90

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static question for action-dispatch. Can an independently written Rust body
reproduce the checks between each arm 90 entry and the outcome action
switch? See [prior semantic work](../RE-010-node115-outcome-handlers/README.md)
for the naming and the separate switch.

## Observed scope

| Path | Half-open FDE | Raw equal | Outside RELA | Caller sites |
| --- | --- | ---: | ---: | --- |
| Central | 0x283c2d0..0x283c628 | 834/856 | 832/832 | 0x2bdcab1, 0x2c15e75 |
| Timed | 0x4fe9d90..0x4fea16f | 948/991 | 947/947 | 0x55284f6, 0x55fa9c5 |
| Recording | 0x4fea170..0x4fea54f | 948/991 | 947/947 | 0x5523456, 0x55fba95 |

These are three distinct compiler bodies and three disjoint FDEs. All
2,726 non-relocation bytes agree. 2,730 of 2,838 bytes agree raw. Every
caller is decoded from its parent FDE. The parent starts, sizes, hashes
and call bytes are recorded in [census.json](census.json).

### Central

The complete FDE [0x283c2d0, 0x283c628) decodes to 174 instructions. Direct
calls at 0x2bdcab1 and 0x2c15e75 come from the 4,293-byte dispatcher at
0x2bdbaa0 and the 1,233-byte wrapper at 0x2c15b40. The latter has a separate
[comparison history](../RE-010-node115-central-outcome-deploy-tail-dup/README.md).
The compiler FUNC spans all 856 bytes. 834 bytes agree raw and 832 of 832
agree outside the following six four-byte ELF relocation fields. The CIE and
CFA compare equal under the repository comparator. Neither frame has an LSDA
or personality reference.

| Decimal offset | RELA kind | Addend | Decoded target |
| ---: | --- | ---: | --- |
| 61 | GOTPCREL | -4 | 0x64e6a28 resolves to 0x3c09c90 |
| 185 | PC32 | -4 | first 16 zero bytes at 0x60e8f0 |
| 203 | PC32 | 12 | last four zero bytes at 0x60e900 |
| 251 | PC32 | -4 | 19 bytes at 0x60e904, deployment disabled |
| 644 | PLT32 | -4 | 0x2a8a770 |
| 743 | PLT32 | -4 | 0x2c59960 |

The checker validates the two constants in their defining compiler objects
and target .rodata. The +12 addend uses the same zero symbol and reaches
byte 16. Capstone 5.0.7 reports a two-byte displacement size on the movd at
0x283c397. The four bytes from the displacement offset to the instruction
end encode the decoded signed displacement, verified independently against
the relocation width and resolved address. No additional RIP reference or
vtable occurs in this body.

### Timed and recording

Each full FDE has 198 instructions, equal CIE and CFA, no personality or
LSDA and eleven four-byte RELA fields. The map and disable flag shift by
0xb70 in recording, from +0x968 to +0x14d8 and +0x42ac to +0x4e1c. The
flag pair stays at +0x7b8. The maps are passed separately to 0x4ef4480.

| Decimal offsets | RELA kind | Decoded targets in order |
| --- | --- | --- |
| 64 | GOTPCREL | 0x64e6a28 as above |
| 200, 218, 266 | PC32 | 0x928d27, 0x928d37 and 0x92a50a, same constants as central |
| 663 | PLT32 | 0x4ef4480 |
| 670, 783 | GOTPCREL | 0x64e71a8 resolves to 0x64fd9b0 |
| 745, 752 | PC32 | 0x64aa698 vtable and 0x64aa6c0 Location |
| 776 | GOTPCREL | 0x64df9f0 resolves to 0x5c87d50 |
| 872 | PLT32 | 0x55cfe90 timed or 0x55d1ff0 recording |

Addends are -4 except +12 at 218. The 72-byte static at 0x64fd9b0 has
an initializer pointer to 0x3d1e770 and state 3 at +64. Both paths read
the state before testing the lookup result. This agrees with eager
evaluation of the LazyLock fallback in unwrap_or. A cold hint on the
clear unified flag reproduces the order of its test and the class bound.
This is a compiler choice for this probe.

The Location relocation reaches the 76-byte rustc path at 0x44e31f for
std/src/sync/once.rs, line 219 column 20. The vtable has null drop,
size and alignment 8, then pointers at +24 and +32 to 0x561fc40 and
0x5613900. Both compiled entries have the same 93-byte unlinked hash
as the prior candidates of foundation's node115-btree-once-w12 rows
in [dep-rust-std.json](../../byte-windows/dep-rust-std.json). The
checker compares the data records, slot values, compiler relocations
and the two thunk hashes. No extra windows for these dependencies.

## Interpretation and controls

[deploy.rs](deploy.rs) models the central byte +0x42ac as an early disable flag (0x108).
After lookup, a nonzero 20-byte deployer needs +0x2aa enabled (0x191 on
failure). Class +0x3c equal to 4 needs +0x7b8. Other classes pass below
3 or with +0x7b9 set. Failure returns 0x185. The final call receives the
deployer and request +24. Its success tag 0x1a2 becomes response 14.

A scoped key between authorization and class lookup reproduces the order
of stores to stack +0x60 then +0x5c in central and +0x68 then +0x64 in
the upper paths. A direct binding retains the size,
relocation offsets and unwind frame but reverses those stores. Each set of seven
differences outside relocation fields is preserved in [census.json](census.json)
with the control and target hex. [bodies.bin](bodies.bin) contains only
the three unlinked compiler bodies. The replay rejects 2,874 one-bit
mutations, covering every body byte, thirty incoming call bytes and six
unwind samples.
[cases.rs](cases.rs) checks the early exits, last deployer byte, classes
0 through 5 under all four flag combinations and downstream error propagation
with synthetic test doubles. No captured code is executed.

## Reproduction

From the root with locked dependencies cached, [census.py](census.py) builds
the allocator through the existing action-dispatch logic harness offline,
then uses rustc 1.95.0, 16 codegen units, thin LTO, opt-level 3 and checked
overflow. Two builds per layout must agree. Archive replay allows compiler symbol
hash suffixes to vary while checking role, contents and offsets. Use --write
only for the initial capture. [offline.log](offline.log) records the versions
and comparison output.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-outcome-deploy-processors
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/census.py" --tests
python3 -B -m unittest tests.test_action_dispatch_central_outcome_deploy_115 tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

## Limits

Rust layouts represent the touched fields and ABI only. The original types,
source lifetimes and optimization settings remain unknown. Lookup is external.
Account and finish are compiler stand-ins. The central account stand-in
is 38 bytes and the upper versions are 30 bytes. Finish is 26 bytes.
Target helper FDEs are hashed separately. The initializer, system Once
operation, authorization, map lookup, account helper and outcome switch
remain external to the comparisons. The test default class is synthetic.
No helper, caller, linked image, execution or identity gate credit.
