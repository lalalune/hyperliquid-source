# RE-004 #3908 · Which token rows enter the address index?

Assets, Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5911693fe0 plus the independent Rust [address projection](../RE-004-token-address-115/address.rs)
whose input digest is in [offline.log](offline.log). This extends that packet's
ThinLTO diagnostic through the collector's relocations, reserve callee, CFI,
exception table, twin scan and negative controls. One new complete FDE.
The root and its sort helper receive no additional credit.

## Observations

The direct call at ELF VA 0x3c4ae5b (`e8 50 38 18 00`) reaches
[0x3dce6b0, 0x3dce8e6), file offset 0x3dcd6b0. Ten INT3 bytes follow.
The root supplies a pointer to metadata, zero and the token count. The
callee checks the exclusive range end before scanning and separately checks
each candidate against metadata +40 before loading through +32.

* At 0x3dce6d5 the index is multiplied by 344. Bit zero of byte +300
  gates copying bytes +301 through +320 and byte +321. Empty ranges
  and all-absent scans return capacity 0, pointer 8 and length 0.
* First success at 0x3dce72d allocates 160 bytes. The stores place the
  20-byte key at +0, original index at +24 and trailing byte at +32.
  Capacity starts at four. The second scan at 0x3dce7c0 advances past
  absent tokens without advancing the output count. At capacity the
  call at 0x3dce81c requests one more row of size 40 and alignment 8.
  At 0x3dce83c onward the saved **input** index goes into the output.
  No sorting or duplicate elimination occurs inside this FDE.
* Both out-of-bounds paths load the same Location, 0x64768d8.
  Its RELATIVE pointer resolves to 0x432b6f, `l1/src/spot_meta.rs`,
  line 119 column 33. Only the second path has an allocated vector.
  Cleanup at 0x3dce8bc frees 40 times capacity if nonzero, then resumes.
  Allocation failure passes 8 and 160 at 0x3dce8aa.

## Inference and implementation

The Rust projection uses a range, filter_map, Option of an address and a
byte, then Vec collection. The standard library specializes SpecFromIter
with the inlined spot metadata access. The token layout, retained index,
presence test and diagnostic path tie this instance to assets. The name
of the byte and the other fields of the token remain unknown.

The ordinary object profile from the address packet differed in 103
non-relocation bytes. In that build the collector calls an allocation
shim. With ThinLTO the immediate 160 and malloc call agree. ThinLTO
also shortens the outer function by one byte. These are distinct profiles.
The [unplaced object body](bodies.bin) and [full records](census.json)
from two builds agree. Raw equality is 531/566. All 530 bytes outside
nine four-byte displacements match. The checker requires addend -4,
zero placeholders, call or LEA opcode, symbol role and relocation type,
then places each reference and compares all 566 bytes. The complete
same-length .text FDE scan finds only this VA.

| Field offset | ELF relocation | Destination and evidence |
| --- | --- | --- |
| 156 | GOTPCREL | 0x64df480 → 0x6355830, malloc |
| 365 | PLT32 | 0x43bd910, reserve, 130/142 raw with three references to handle_error and finish_grow |
| 481, 494 | PC32 | 0x64768d8, shared Location |
| 487, 500 | GOTPCREL | 0x64df830 → 0x1680c10, unwrap_failed |
| 518 | GOTPCREL | 0x64df498 → 0x141e264, handle_error |
| 554 | GOTPCREL | 0x64df4a0 → 0x635de30, sdallocx |
| 562 | PLT32 | 0x63f0a50 → JUMP_SLOT 0x64ee178, _Unwind_Resume |

CFI instructions and 28 LSDA bytes match. CIE comparison excludes the
personality displacement. The source Location has path length 55, line
29 column 25, so data identity remains open. There is no vtable dispatch
in this body. Personality linkage, allocator internals, finish_grow and a
single profile matching both caller and callee remain open. No gate change.

## Reproduce

From repository root with cached locked batch 19 dependencies. The log
strips the checkout path. Rust 1.95.0, LLVM 22.1.2, edition 2024, opt 3,
overflow checks, ThinLTO and 16 codegen units. Only the independent Rust
tests run. No execution of the captured programs or ThinLTO binary.

```sh
p=research/work-items/RE-004-token-collect-115
bash "$p/replay.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3dce6b0 --stop-address=0x3dce8e6 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x43bd910 --stop-address=0x43bd99e artifacts/node/115/hl-node
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Sixteen mutations must fail, covering all nine displacements plus the
stride, tag offset, presence mask, initial allocation, growth branch,
row size and trailing field offset. The address tests cover 0, 1, 2,
20, 21, 64, 65 and 96 tokens, an absent entry, duplicate keys, a last-byte
key difference and retained bytes 0 and 255. The next question is whether
the large stable sort can retain its indirect call under ThinLTO.
