# RE-004 #3908 · Capped spot order at 0x449bd50

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 46381636e50ceee19f5fe5f5b00cd6793df2e06d. One new complete
relocation-qualified window. Identity remains open.

## Reproduce

Run at repository root on Linux x86-64 with the b19 locked allocator
dependencies available offline. Only the independent Rust tests execute.

```sh
p=research/work-items/RE-004-capped-spot-order-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x449bd50 --stop-address=0x449bf26 "$elf"
objdump -d -Mintel --start-address=0x434f580 --stop-address=0x434f65c "$elf"
objdump -d -Mintel --start-address=0x44df210 --stop-address=0x44df2c9 "$elf"
```

[replay.sh](replay.sh) builds [cap.rs](cap.rs) twice as static archives
with rustc 1.95.0, four codegen units, opt-level 3, overflow checks,
ThinLTO and inline threshold 325. [offline.log](offline.log) records
versions, source hashes and the initial run with `--generate`. The two
builds must agree on the three symbols' code, relocations and unwind
records. [census.json](census.json) retains all operand destinations,
raw target bytes, support code, CIEs, FDEs, LSDA and corruption results.
[bodies.bin](bodies.bin) contains only the unplaced constructor.

## Observations

All addresses are ELF VAs with exclusive ends. The matching exchange
callers [0x2c80670 and 0x5a31270](../RE-010-node115-exchange-bole-order/)
use slot 0x64e7f30 at 0x2c809b1 and 0x5a315b1. Both compare R8 with one
and add carry. The resulting nonzero word survives to the constructor.
The caller passes the pair, metadata and a Location on the stack.
At 0x449bd6a the constructor compares the pair index against metadata
+16. Out of range reaches 0x449beff with its own spot_meta.rs 590:25
descriptor at 0x648bfc0. On success the first word of the 32-byte row
enters RSI. R9 moves to RDI and RDX still holds the metadata for the
call via 0x64e4ef0 to 0x434f580. The callee reads token length at RDX+40
and selects a 344-byte row. Its division truncates after forming the
power of ten from bytes 73 and 72. Missing token and invalid scale
reach separate unwrap sites at 119:33 and 1206:57.

At 0x449bda4 unsigned division by the R8 input bounds the scaled
quantity by floor(10^18 / factor). MUL, SETO and SETA reject overflow
or products above 0x7ffffffffffffffe. As in the
[earlier bound proof](../RE-007-node115-bole-record-bound/), the minimum
makes that refusal unreachable for every nonzero factor. The refusal
code still exists and releases four optional buffers in place.
Success copies 592 bytes and writes factor, index, capped quantity,
product and zero at +592 through +624, a 12-byte stamp at +632 and
one byte at +644. Caller changes after return remain separate.

## Inferences and comparison

The model reuses the [spot product](../RE-004-spot-product-115/product.rs)
record layout and the decimal rule from [b2](../RE-004-i3908-b2-asset-lookups/).
NonZeroU64, a Boolean side, the stamp shape, opaque fields and the
track_caller annotation are inferred. An ordinary metadata accessor
keeps the bounds location local. Direct indexing inside the tracked
function used the incoming Location instead and produced 468 bytes.
Omitting metadata from the scale call gave 407/470 raw with an incorrect
RAX load. Inspecting the callee's RDX accesses resolved the operand.
The larger inline budget retains a call to array drop on unwind while
inlining ordinary refusal cleanup, resolving the [b14 gap](../RE-004-i3908-b14-token-users-and-pairs/).

| FDE | Raw | Outside relocations | Placed | Role |
| --- | ---: | ---: | ---: | --- |
| 0x449bd50..0x449bf26 | 432/470 | 430/430 | 470/470 | New |
| 0x434f580..0x434f65c | 204/220 | 204/204 | 220/220 | Existing scale |
| 0x44df210..0x44df2c9 | 173/185 | 169/169 | 185/185 | Existing array drop |

Only the signed four-byte PC32, GOTPCREL and PLT32 fields emitted by
rustc are placed, each with addend -4. The sole constructor hit among
49 same-size .text FDEs resolves the drop call at 0x449bf19 to
0x44df210. Sixteen drop bodies pass the masked scan. None are added.
The CFI instructions match with four extra trailing padding nops on
the scale object. The constructor LSDA has 25 defined bytes and three
padding zeros. The two protected ranges at +0x3c and +0x1af route to
+0x1c1, which drops the pair and resumes unwinding. The cleanup's final
allocator reference is a tail jump. All 875 low-bit byte mutations
and 18 one-byte destination shifts fail placement. Seven Rust tests
include quotient boundaries, invalid rows, powers 19 and 20 and
decimal underflow.

No vtable dispatch is visible in these bodies. Source Location objects,
personality binding, dynamic memcpy, allocator and unwinder internals,
uninterpreted payloads and linked layout remain outside identity.
Next compare the related spot pair consumer at 0x3d19aa0, including its
two inlined metadata lookups and the still partial map at 0x46decb0.


## Review fix, 2026-12-23 (assets lead)

Node 115 loads the panic Location `l1/src/spot_meta.rs:590:25` in 0x449bd50; the harness had that code in `cap.rs`.
It is now `Meta::base` in `l1/src/spot_meta.rs` (a `[path]` module, placed on that line and column) and
`replay.sh` passes `--remap-path-prefix PACKET/=` so rustc writes the file name as node 115 does.
The replay passes without --generate: bodies.bin and census.json are unchanged; offline.log differs only in the cap.rs digest.
After the change `tools/panic_locations_115.py` reports 0 first-party Locations without harness code.
