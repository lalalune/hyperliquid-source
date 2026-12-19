# RE-001 #3914 · ABI tuple error at 0x3897e00

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8fd44d014f. This packet follows the [packed byte reader](../RE-001-abi-packed-392c7a0/)
and [action 9](../RE-011-i3918-evm-action9-38d3490/) from the l1-shared ABI
decoder. Does a failed tuple check render the input as received or encode
the decoded token again?

## Evidence

Addresses are ELF VAs. The caller [0x38d3490,0x38d3877) calls 0x392c7a0
at 0x38d350f and [0x3897e00,0x389829e) at 0x38d3688. GNU readelf and
the independent FDE parser agree on the latter 1,182 bytes. At 0x3897e00
RDI carries the output location and RSI references the decoded tuple.
The function builds a vector of 32-byte words and tracks suffix offsets
separately. Four calls via 0x64df8e0 reach 0x14502d0, which calls
0x1450330 (size shifted left five bits). One via 0x64e61f0 reaches
0x5bc3d60 and then 0x5bc3dc0 (size multiplied by eight).

The calls at 0x38980e9 and 0x3898108 copy the payload and zero the
tail. At 0x38980f2 the length is masked with 31 and the zero case
skips the padding call. At 0x3898173 the word count becomes a byte
count. The call at 0x3898188 passes output+32 to 0x4592620. Stores
through 0x38981ae set a borrowed string marker, the pointer 0x79f248,
length 16 and tag zero. The literal is `(address,string)`.
The inferred operation is Alloy TypeCheckFail with the hex of the
re-encoded token. In particular a partial last word is padded, and
unconsumed input bytes are absent. This describes the error path
after token decoding. The earlier head check and decode errors have
separate handling.

## Implementation and comparison

error.rs implements the operation using the locked Alloy 1.6.1 API.
build.sh adds the tuple to a temporary copy of the linked decoder
probe. It separates the decoder library from main, retains five string
tuple decoders, 20 error constructors and Vec<u64>::reserve to control
codegen unit assignment. The const-hex rlib is from the locked release
build. These are probe choices. The original workspace is unknown.

Two ThinLTO links give identical .text and comparison records. The
compiled function [0x455d0,0x45a6e) matches at 1,051 raw positions
and all 1,050 positions outside 33 four-byte fields. The checker pairs
each instruction with .rela.text, checks 21 GOTPCREL, six PLT32 and
six PC32 destinations, and compares both literals. Four panic locations
agree on file suffix, line and column. The source paths differ in
prefix and length. The 73 LSDA bytes and CIE/CFA programs agree after
resolving pointers and allowing trailing zero CFA padding.

census.json preserves the linked body, raw operands, frame records,
caller and control. bodies.bin holds the unmodified compiled extent.
Each link rejects 1,182 individual source byte mutations, 33 redirected
node operands, four changed bounds and 33 omitted fields. Forcing
the nested formatter inline produces 1,194 bytes. That negative
control receives no credit.

## Reproduce

From the repository root on Linux x86-64 with the predecessor's locked
dependencies cached, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and GNU binutils 2.42. Builds use opt-level 3,
overflow checks and two codegen units. No compared binary executes.

```sh
D=research/work-items/RE-001-abi-error-3897e00
P=research/work-items/RE-001-abi-frames-38d3880
(cd "$D" && sha256sum -c MANIFEST.sha256)
W=$(mktemp -d work/abi-error.XXXXXXXX)
bash "$P/build.sh" "$W/base"
bash "$D/build.sh" "$W/base" "$W/builds"
python3 -B "$D/census.py" "$W/builds" > "$W/replay"
cmp "$D/offline.log" "$W/replay"
readelf -Wwf artifacts/node/115/hl-node | grep 'pc=0000000003897e00'
readelf -Wr "$W/builds/a/probe"
objdump -d -Mintel --start-address=0x38d3490 --stop-address=0x38d3877 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3897e00 --stop-address=0x389829e artifacts/node/115/hl-node
```

Regeneration uses --write on census.py followed by python3 -B
on register.py and make catalogue with the packet staged.

## Limits

Six of eleven local helpers agree outside their own fields. malloc,
sdallocx, both grow_one instances and reserve have different extents.
The helper screen leaves transitive relocations and data open. No
vtable dispatch occurs in this body. This one window is allocated
to vendored-crates. No first-party credit or gate change. The next
question is why 0x38d3490 uses a smaller stack frame than the
1,007-byte probe and delays address extraction until after the
string conversion.
