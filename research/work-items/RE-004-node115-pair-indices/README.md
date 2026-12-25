# RE-004 #3908 — Filter spot pair indices by the second word

Component assets, node #115 Linux x86-64, ELF virtual addresses.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Research base 432db8c937. Can the 403-byte collector left open by
[the 398-byte comparison](../RE-004-node115-token-index-collect/)
be reconstructed without reusing its candidate or masking a store?

## Observations

The sole direct .text E8/E9 reference is a call at 0x2c536b2 inside
the FDE starting at 0x2c53550. The scan decodes from the caller's
start to check instruction alignment. At 0x2c5366d and 0x2c53684..0x2c536b2
the caller prepares four words at rsp+0x50 for rsi. They point to the
vector at r14+0x90 and a key at rsp+0x30, followed by 0 and the length
from r14+0xa0. The return storage at rsp+0x38 is passed in rdi.

* 0x235fee0..0x235ff0b searches a half-open range using unsigned compares.
  Each candidate has a length check before the load at stride 32, offset
  8. No hit returns the vector triple (0, 8, 0) at 0x235ffaf.
* The first hit allocates 32 bytes and writes the index at 0x235ff23.
  Stack capacity, pointer and length follow, including the immediate 1
  at 0x235ff33. The second scan at 0x235ff50 uses the same predicate.
  When full, the call at 0x235ff90 passes length, 1, 8 and 8. The push
  stores the new length at 0x235ffa8 before jumping back to 0x235ff45.
* Both bounds paths use Location 0x6440960. Its R_X86_64_RELATIVE
  addend 0x432b6f, length 19 and line/column 590/25 identify
  `l1/src/spot_meta.rs`. Cleanup at 0x236001e deallocates with cap * 8
  and flags 0 when capacity is nonzero, then resumes via 0x63f0a50.

## Implementation and comparison

The MIT Rust harness uses a borrowed filter with an explicit end read,
a first match, then a move of the initialized vector before extend.
Ordinary filter/collect gave 398 bytes. Extending the same local after
push with the end read first gave 403 bytes with 14 unmasked differences
around the initial stores. Moving the vector separates initialization
and extension in the model. This reproduces the store order in #115.
The exact original Rust spelling and the meaning of the key remain
inferences. The second word is consistent with a quote token index.

| ELF range, exclusive end | Role | Raw equal | RELA fields | Same-length masked hits |
| --- | --- | ---: | ---: | ---: |
| 0x235feb0..0x2360043 | pair_indices | 367/403 | 9 | 1 |
| 0x231e050..0x231e0de | RawVec reserve | 130/142 | 3 | 35 |
| 0x231dc90..0x231dd79 | RawVec finish_grow | 217/233 | 4 | 37 |

All three full STT_FUNC sections agree outside the listed four-byte
PC32, PLT32 or GOTPCREL fields (addend -4). Only the first row is
registered. The other two use the exact symbols from the parent call
relocations and the addresses chosen by the target calls. They receive
no additional credit, including their copies. The collector has no
vtable operands. The checker compares the CFI programs ignoring trailing
DW_CFA_nop padding, checks the CIE outside its personality reference
and compares all 28 exception-table bytes at 0x212a28. The collector's
FDE starts at 0x10fc71c in .eh_frame.

`bodies.bin` concatenates the unmodified object sections in table order.
`census.json` gives digests, raw difference offsets, masks, destinations,
GOT addends, frames, LSDA and twin lists. Assignment of the stated
link addresses reproduces the three bodies. This does not place the
rest of the ELF. Native allocator entry points, panic and unwind
implementations, linked personality, source locations in the harness,
and indirect callers remain open. No gate change. Next trace the
key preparation and consumption in 0x2c53550.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0 (LLVM 22.1.2).
The locked offline harness uses the vendored tikv-jemallocator 0.6.0
pins from RE-004-i3908-b13-asset-display-names. The comparator follows
RE-004-node115-perp-asset-rmp. No captured code runs.

```sh
p=research/work-items/RE-004-node115-pair-indices
python3 -B "$p/census.py" >work/pair-indices.log
cmp work/pair-indices.log "$p/offline.log"
cargo +1.95.0 test --offline --locked -p pair_index_l1 --manifest-path "$p/harness/Cargo.toml" --target-dir work/i5/units -j5
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x235feb0 --stop-address=0x2360043 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2c53550 --stop-address=0x2c536b7 artifacts/node/115/hl-node
make verify catalogue-check
```

The checker requires two fresh ThinLTO builds to agree, rejects an opcode
change and truncation for each body, and shows that every redirected
operand passes masking alone but fails destination comparison. Three
Rust tests check the second word, range endpoints, no hits, capacity
4 and growth through 19 hits, and both bounds paths. These are source
checks only. To regenerate run census.py --generate, register.py and
make catalogue in that order.

## Panic-location content (2026-12-22)

The window loads one first-party Location, l1/src/spot_meta.rs:590:25 (the pair index). The harness named ti.rs; the index now sits in harness l1/src/spot_meta.rs on that line and column (set by padding; the other lines of that file are not recovered). census.py --generate changed only an LLVM anonymous symbol name in census.json; census.py output is unchanged (cmp with offline.log). locations.log holds tools/panic_locations_115.py and the operand audit.
