# RE-001 #3914 · Action 9 ABI decoder at 0x38d3490

Component l1-shared, base 8601f56194. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can one Rust link reproduce the remaining dynamic instance of
`utils::abi_decode` together with its packed reader and failure constructor?

## Evidence

Addresses are ELF virtual addresses. In the dispatcher FDE
[0x38bf120,0x38c044c), 0x38bfdbc calls 0x38bee80 before 0x38bfdd7
calls [0x38d3490,0x38d3877). Both checks branch to 0x38c0323 on
failure. The nine alignment bytes before 0x38d3880 are excluded.
The [action study](../RE-011-i3918-evm-action9-38d3490/) describes
the separate head check. The [ownership study](../RE-001-i3914-l1-shared-residual-ownership/)
places this generic with the other fifteen L1 instances. The dispatcher
itself belongs to the EVM work.

The decoder receives output storage in RDI and a slice in RSI/RDX.
At 0x38d34d5 a length at most 31 takes the short input path. It sets
the next offset to 32 and calls 0x392c7a0 at 0x38d350f. After a tag
12 result it checks the first twelve bytes of the address word for
zero at 0x38d3575..0x38d35ac. The indirect calls at 0x38d35c0 and
0x38d35e0 resolve to 0x16815e0 and 0x141ca00. They match the bodies
of Rust UTF-8 validation and lossy conversion outside their own fields.
Invalid padding or UTF-8 takes the type-error path at 0x38d3688.
Thus the conversion helper's lossy API does not imply invalid UTF-8
is accepted. The valid path extracts the 20 address bytes starting
at 0x38d3648, after string materialization. Failure stores the high-bit
sentinel at output+24. The caller tests that slot at 0x38bfddc.

## Implementation and comparison

The independent Rust probe in tuple.rs uses the previously locked Alloy
1.6.1 harness. A generic validation step and a borrowed extractor that
converts text first reproduce the ordering. Keeping the cold hex formatter
in its own module reproduces the error constructor in this same link.
These are code generation choices. The original module layout is unknown.

| FDE | Bytes | Raw equal | Equal outside fields | Four-byte fields |
| --- | ---: | ---: | ---: | ---: |
| 0x38d3490 | 999 | 929 | 919/919 | 20 |
| 0x392c7a0 | 529 | 505 | 497/497 | 8 |
| 0x3897e00 | 1,182 | 1,056 | 1,050/1,050 | 33 |

Only the first row is new. The [reader](../RE-001-abi-packed-392c7a0/)
and [error](../RE-001-abi-error-3897e00/) are already credited as dependencies.
The two links have identical .text and records. bodies.bin is the original
linked decoder. census.json retains the caller, complete comparisons,
operands, control body, helper screens and frame data. The decoder mask
contains eight PLT32, ten GOTPCREL and two TPOFF32 fields from .rela.text.
The checker pairs instructions and resolves direct calls, GOT slots,
imports and panic TLS at offsets -0x460 and -0x458 in the node.
The CIE and CFA programs agree after pointer resolution and trailing
zero padding normalization. All eight exception rows agree, including
cleanup and catch pads. The 60-byte LSDA agrees byte for byte.
The argument cache and its Once vtable are checked separately.

Replacing the extractor with direct tuple detokenization yields 1,020
bytes. Each link rejects 919 single-byte changes outside the mask,
40 destination changes, 20 field omissions, four extent changes and
mutations of the normalized unwind data, 1,131 controls in total.

## Reproduce

From repository root on Linux x86-64 with the locked dependencies cached,
rustc 1.95.0 (59807616e), Python 3.12, Capstone 5.0.7, pyelftools 0.33 and
GNU binutils. The probe uses opt-level 3, overflow checks, ThinLTO, two
codegen units and the library split and retained roots of the error packet.
The build scripts compile only. No compared executable runs.

```sh
D=research/work-items/RE-001-abi-string-38d3490
P=research/work-items/RE-001-abi-frames-38d3880
(cd "$D" && sha256sum -c MANIFEST.sha256)
W=$(mktemp -d work/abi-string.XXXXXXXX)
bash "$P/build.sh" "$W/base"
bash "$D/build.sh" "$W/base" "$W/joint"
python3 -B "$D/census.py" "$W/joint" > "$W/replay"
cmp "$D/offline.log" "$W/replay"
python3 -B -m unittest tests.test_l1_shared_abi_decode_115 tests.test_evm_action9_115
readelf -Wwf artifacts/node/115/hl-node | grep 'pc=00000000038d3490'
objdump -d -Mintel --start-address=0x38d3490 --stop-address=0x38d3877 artifacts/node/115/hl-node
readelf -Wr "$W/joint/a/probe"
```

Regeneration uses --write with census.py, then register.py and make
catalogue with the packet staged.

## Limits

Ten of thirteen local decoder callees match outside their own fields.
The panic-message stand-in is 414 versus 541 bytes at 0x452a890.
malloc and sdallocx differ in length. Transitive differences include
the offset parser (357 versus 119), hex encoder (369 versus 372),
reserve and two growth functions. Helper screens do not close their
nested data or relocations. The separate 660-byte head check, the full
component denominator and global ELF layout remain open. No gate change.
Next test whether the offset parser and hex encoder can match in this
link while preserving all three results above.
