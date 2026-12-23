# RE-005 #3912 Compact JSON cancellation sequences

Component action-wire, dependency vendored-crates. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static study on 4ccbfac4d6. Can the two distinct vector callees of the
565-byte compact cancellation writers be reproduced including the first
element, empty list, loop and early errors?

## Evidence

All addresses are ELF VAs. Subtract 0x1000 for .text file offsets.
[census.py](census.py) replays the parent packets' dispatcher checks
in 0x2bd0ef0 and verifies both calls at parent +268 following the
`cancels` reference. The [records](census.json) retain caller blocks,
the full FDE bounds and the decoded references. The earlier
[Cancel](../RE-005-action-cancel-25e56a0/) build yielded a 1,456-byte
helper. [CancelByCloid](../RE-005-action-cloid-25e1f40/) also left its
sequence unmatched. Neither parent nor the separate
[pretty sequences](../RE-005-action-cancel-seq-255ccc0/) receives credit here.

| Observation | Cancel | CancelByCloid |
| --- | --- | --- |
| Dispatcher call → parent | 0x2bd21ee → 0x25e56a0 | 0x2bd1d6f → 0x25e1f40 |
| Sequence call | 0x25e57ac | 0x25e204c |
| FDE, half-open extent | 0xd1f04c [0x2525200, 0x252582e) | 0xd20608 [0x2544380, 0x2544932) |
| Store opening bracket, test count | 0x252522d, 0x2525238 | 0x25443ad, 0x25443b8 |
| Empty closing bracket | 0x25253d4 | 0x254453e |
| Compare count to 1, nonempty closing bracket | 0x25253a0, 0x25253ba | 0x254450a, 0x2544524 |
| Loop comma, cursor advance | 0x2525424, 16 at 0x252559e | 0x2544595, 20 at 0x25446df |

Both read data and count at vector +8 and +16. Each first row and
subsequent row calls 0x25a0dc0 for the asset. It reads a dword for
0x243bf10. Cancel passes row +8 with key `a`, then a qword at +0 to
0x243c060 after key `o`. CancelByCloid passes row +16 with key `asset`,
then row +0 and length 16 with a cleared 34-byte buffer to 0x26310e0
after key `cloid`. The first such calls are at 0x252533f and 0x25444e1.
A nonzero asset result skips the remaining fields. The invalid compound
path calls the syntax helper with code 10 through slot 0x64e0b08.
The unsigned widths, Vec, wrapper types and hex model in [driver.rs](driver.rs)
are inferences from these operations and the helper comparisons.

## Implementation and comparison

[build.sh](build.sh) uses the RE-010 decoder harness's locked dependencies
(Cargo.lock SHA-256 f9a1bc644d84934a88f5525dfab519d6ab5a1072745a780bbb8b9804c8f06655).
[profile.py](profile.py) adapts the MIT compact profile in an isolated
serde_json 1.0.154 copy. It restores serde_core collect_seq, outlines
the repeated asset field and integer conversions, and retains writer,
string, formatter argument order in escaping. Only the order ID uses a
fresh compact writer borrow before loading its number. These probe
choices apply to the named fields here. The alternate raw-value path
in the asset helper is a model limitation.

Two clean builds agree on the complete STT_FUNC objects, comparisons
and links. CIE and FDE programs match after excluding CIE distance and
initial PC. Neither has an LSDA. The [object bytes](bodies.bin) have
two relocation-qualified matches, zero raw matches and zero unmatched.
The masks cover exactly the following four-byte RELA fields with addend
-4. The linked operand destinations and every key are checked separately.

| Sequence | Raw | Fixed | PLT32 / PC32 / GOTPCREL | Control fixed differences |
| --- | --- | --- | --- | --- |
| Cancel | 1462/1582 | 1458/1458 | 24 / 4 / 3 | 20 |
| CancelByCloid | 1356/1458 | 1350/1350 | 22 / 4 / 1 | 4 |

The same-size controls keep the ordinary ID borrow and formatter-before-string
escape signature. Both change key length argument registers. The order ID
case also reverses loads. Truncation and extension fail for each function.
Every low-bit flip changes a fixed byte or a resolved operand. Both memcpy
slots resolve by import. No vtable call was observed.

## Reproduce

Use Linux x86-64, Rust 1.95.0 (59807616e), Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and binutils 2.42. The script uses 16 dependency units,
two driver units, optimization 3, checked overflow and ThinLTO.
From the repository root with fresh output directories, run

```sh
set -eo pipefail
p=research/work-items/RE-005-compact-cancel-2525200
for d in work/row152a work/row152b; do bash "$p/build.sh" "$d"; done
python3 -B "$p/census.py" --builds work/row152a work/row152b | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2525200 --stop-address=0x252582e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2544380 --stop-address=0x2544932 artifacts/node/115/hl-node
```

Add `--write` to the paired run to regenerate evidence. Initial registration
uses `python3 -B "$p/register.py"` and `make catalogue`. No target or
probe executable was run.

## Remaining gaps

[offline.log](offline.log) reports local and target helper lengths. Only
syntax qualifies in this build. The 322-byte digit writer differs at
+277 and +278. Reserve, asset, escape and hex differ in length.
The verifier separately checks the prior placed reserve, digit, escape
and syntax bodies and prior relocation-qualified asset and hex objects.
These checks do not establish a single linked helper closure. Final data
and relocation placement, private source types, runtime behavior and
full action-wire identity remain open. No gate change. Next test whether
the same borrowed compact model can reproduce the shared asset helper
with the target's unreachable branch in this build.
