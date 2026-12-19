# RE-001 #3914 · Dynamic ABI slice at 0x392c7a0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 9a8b13e0d1. L1-shared call path, foundation dependency
allocation following the [other Alloy ABI windows](../RE-010-node115-l1-shared-abi-decode/).
Only the previously unmatched PackedSeqToken instance is registered.

## Evidence

The [action-9 study](../RE-011-i3918-evm-action9-38d3490/) identified
the string helper but left compiled identity open. In ELF virtual
addresses the 999-byte FDE [0x38d3490,0x38d3877) calls 0x392c7a0
at 0x38d350f with the decoder at RSP+128, after storing 32 at RSP+144.
The helper has its own FDE [0x392c7a0,0x392c9b1). Its calls at
0x392c803 and 0x392c90f reach the same 119-byte offset parser.
Six other calls reach the Alloy error drop.

The cursor at +16 must permit adding 32 without overflow and remain
within the input. At 0x392c817 the depth byte at +24 must be at most 15
to follow the indirection. At 0x392c8d1 the child offset is subtracted
from available length. The child must contain a full length word.
0x392c922 checks whether 32 plus payload length overflows, and
0x392c93b accepts equality with the remaining child extent. Success
returns a pointer just beyond the length word and its byte count with
tag 12. No rounded-up tail length or UTF-8 check occurs in this helper.
These checks fit Alloy's packed bytes and string representation.
The caller's separate admission rules still apply.

## Linked comparison

build.sh adds the action-9 tuple and three other dynamic tuples to a
temporary copy of the prior Rust probe. Different tuple shapes share
the packed token decoder. This preserves a call to it instead of
outlining the entire two-word tuple. The extra instances are compile
context only. Licensed alloy-sol-types 1.6.1 and const-hex 1.14.0 come
from the existing Cargo.lock. No target bytes enter the build.

| Target | Linked | Size | Raw equal | Equal outside fields | Fields |
|---|---|---:|---:|---:|---:|
| 0x392c7a0 | 0x4db60 | 529 | 505 | 497/497 | 8 |
| 0x38f9750 | 0x4d790 | 213 | 193 | 193/193 | 5 |
| 0x3897760 | 0x491a0 | 119 | 112 | 111/111 | 2 |
| 0x4592620 | 0x5e1b0 | 372 | 328 | 328/328 | 11 |
| 0x47358a0 | 0x4dd80 | 319 | 303 | 303/303 | 4 |

Two three-unit links agree on .text and the complete records. Their
full ELF hashes differ. Comparing section payloads with pyelftools in
this run isolated differences to .note.gnu.build-id, .debug_info,
.rela.debug_info, .debug_line, .rela.debug_line and .debug_line_str.
The same distinction applies to the one-word 0x38d3310 probe. Each row
covers an STT_FUNC and corresponding full FDEs. The checker follows
direct calls from the root and checks every four-byte PLT32, PC32
and GOTPCREL operand against the emitted relocation and the two
instruction destinations. It checks the 14-byte offset diagnostic,
the lowercase hex alphabet and the nibble mask, relative GOT slots
and the resume PLT import. CIE and CFA programs agree after pointer
resolution and trailing zero CFA padding. The error drop and hex encoder
also match on 11 and 17 LSDA call-site bytes. The other three have no
LSDA. census.json retains raw code, hashes, operands, frames, both
unmatched caller bodies and the two-unit control. Each link rejects
1,602 byte, destination and extent mutations plus 30 field omissions.

## Replay

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12, pyelftools 0.33,
Capstone 5.0.7. Use cached locked dependencies, opt-level 3, overflow
checks and ThinLTO. No compared program executes.

```sh
D=research/work-items/RE-001-abi-packed-392c7a0
P=research/work-items/RE-001-abi-frames-38d3880
(cd "$D" && sha256sum -c MANIFEST.sha256)
W=$(mktemp -d work/abi-packed.XXXXXXXX)
bash "$P/build.sh" "$W/base"
bash "$D/build.sh" "$W/base" "$W/link"
python3 -B "$D/census.py" "$W/link" >"$W/replay"
cmp "$D/offline.log" "$W/replay"
objdump -d -Mintel --start-address=0x392c7a0 --stop-address=0x392c9b1 artifacts/node/115/hl-node
readelf -Wr "$W/link/a/probe3"
```

Regeneration uses --write on census.py and `python3 -B "$D/register.py"`,
then `make catalogue` with the packet staged.

## Negative result and limits

Two codegen units still reproduce the 529-byte root outside its fields
but both offset calls reach an 83-byte body. This fails the helper
comparison. The caller measures 1,023 bytes with two units or 1,017
with three. Neither matches 999. Allocator, feature-detection cache,
unwind runtime and transitive helper identity remain open. No first-party
credit, duplicate helper registration or gate change. Next resolve
address and string materialization order in 0x38d3490.
