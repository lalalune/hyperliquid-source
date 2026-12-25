# RE-004 #3913 · How do the four remaining FeeRow writers encode r?

Fees, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 613c0e5f61. Static analysis only. These four compiled comparisons
fail identity. No registrations or gate changes.

## Evidence

All addresses are ELF virtual addresses with exclusive ends. The outer
writers at 0x28b7cf0 and 0x3c13960 load the eleven bytes `user_states` at
0x28b7de6 and 0x3c144c5 respectively. The key writer calls precede LEAs
of +0xb0 and +0x888 from r15. The calls at 0x28b7e11 and 0x3c144f2 lead to
0x220fe90 and 0x4196d10. Each collection FDE has one direct call to each
of its two row writers. The E8 scan and instruction replay find no other
direct callers. Indirect edges remain open.

| Row call | Complete row FDE | Model | Raw equal | Remaining offsets after placement (decimal) |
|---|---|---|---:|---|
| 0x2210300 | 0x28b6790..0x28b6ee0 | owned | 1752/1872 | 266, 267 |
| 0x221042d | 0x28b6ee0..0x28b7445 | borrowed | 1261/1381 | 273, 274 |
| 0x4197180 | 0x3c1c2d0..0x3c1ca20 | owned | 1770/1872 | 266, 267, 546, 547 |
| 0x41972ad | 0x3c1bd60..0x3c1c2c5 | borrowed | 1276/1381 | 273, 274, 497, 498 |

In all four, the r path takes 20 bytes at row +197, passes a zeroed
42-byte buffer and clears r8d before the GOT call via 0x64e4d08. The ELF
RELATIVE addend is 0x2eabb50. The lower-case digit table at 0x455d40
also appears in [the hex helper bindings](../RE-002-node115-rust-impl-serde-hex-bindings/).
The returned slice goes to write_str. This supports fixed-width, 0x-prefixed
hexadecimal with a leading zero nibble retained. The earlier
[derived Address](../RE-004-fees-user-row/) yielded 1866/1343 bytes
for a different pair of writers. Here the model changes only Address
serialization and the expected r payload. The economic meaning of r,
the concrete map types and original source expression remain inferences.

## Implementation and comparison

The two post-ThinLTO builds agree on each full STT_FUNC, field record
and extracted unwind comparison. Across four target ranges and two source
bodies, 6059/6506 bytes agree raw. Each has 31 four-byte PC32, PLT32 or
GOTPCREL fields with addend -4. The verifier checks the operand end,
key bytes, direct destinations and GOT slots against the decoded target
and applies S - P - 4. Of the 6010 bytes outside fields, 5998 agree.
No mask covers a branch. All four exception tables agree (80 bytes owned,
84 borrowed), as do the CFI instructions after the FDE augmentation.
CIE placement and personality closure remain open.

Each difference is a pair of adjacent bytes. At 0x28b6896, 0x28b6fed,
0x3c1c3d6 and 0x3c1be6d this guards r. At 0x3c1c4ee and 0x3c1bf4d
it guards m. The target skips the key on equality with zero. The candidate
skips on inequality with one. Exhausting the byte domain gives identical
successors for 0 and 1 and different successors for every value 2..255.
On each successor the verifier follows flag-preserving moves to a fresh
comparison, XOR, or call, assuming the usual ABI where callees do not take
arithmetic flags as inputs. This local argument gives no byte credit.

At both collection starts +0x71..+0x95, the allocation path packs bytes
of serializer configuration. The mask 0xff0101 before shifting left 16
keeps one bit of the high byte at input +0xa. The qword store to rsp+0x98
places that bit at +0x1b relative to the temporary at rsp+0x80.
The borrowed path reads serializer +0xb directly. No proof that every
caller supplies a canonical Boolean or that every helper preserves it.

The verifier rejects changing only one member of each guard pair,
one-byte boundary shifts and shifted destinations. The alternate Rust
build sets skip_leading_zero and yields 1875/1384 bytes with r8d set to
one. Seven model tests cover layout, both map representations, all 32
subsets, named and positional headers, and a leading zero nibble.

The 13 equal-size internal helper VAs span eight distinct compiled symbols.
Their bodies agree after placing their own recorded fields. The records
include secondary targets, dynamic bindings and previews of referenced
data. These are observations only. Data and vtable contents, transitively
called implementations, runtime bindings and global placement remain open.
Other helper sizes differ, including both equality functions, the sequence
collectors and DayParent. No helper or twin receives credit.

## Reproduce

Run at the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, GNU nm 2.42 and rustc 1.95.0 (LLVM 22.1.2).
The build uses the locked token-info-writers workspace offline and prepares
the MIT row source under work/fees-row-hex. It uses opt-level 3, overflow
checks, 16 CGUs, ThinLTO, v0 mangling, inline threshold 200, cold threshold
120 and unswitch threshold 150. These are experimental settings.
Only the independent Rust tests run. The node and visor never run.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-row-hex
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/verify_rows.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `python3 -B "$p/verify_rows.py" --write` to regenerate comparison.json
with original and rebuilt bytes, hashes, placements, exact mismatches,
caller evidence, control objects and unwind records. Next isolate the
key-serialization inlining order that preserves the target Boolean tests
without introducing a stack spill or an extra call.
