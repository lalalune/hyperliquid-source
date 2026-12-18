# RE-007 #3916 · Spot price selection at 0x3bf61d0

Component `risk`, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 03277004f0. The [earlier route analysis](../RE-004-node115-vlm-accounting/spot-routes/README.md)
used resolved rows and left the native lookup calls open. Can the entire
selector including three IndexMap probes be compiled and compared?

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0, Python with
pyelftools 0.33 and Capstone, GNU binutils 2.42. No captured code runs.

```sh
P=research/work-items/RE-007-risk-spot-price-route
mkdir -p work
python3 "$P/verify.py"
target=artifacts/node/115/hl-node
objdump -dw -Mintel --start-address=0x3bf61d0 --stop-address=0x3bf6514 "$target" | sed 's/ <.*//' >work/route.asm
cmp work/route.asm "$P/target.asm"
objdump -dw -Mintel --start-address=0x3bf4cb0 --stop-address=0x3bf4fa0 "$target" | grep -E 'r13|64e78d0'
```

[build.sh](build.sh) compiles the existing locked, vendored book-chain
dependency set offline and uses its indexmap 2.10.0 rlib. Two fresh builds
of [the selector](../../../src/node115-risk-spot-price-route/main.rs) and
the tests are performed. The Book layout and auxiliary entry and raw lookup
uses come from [the sibling reconstruction](../RE-007-node115-risk-book-chain/README.md).
These uses keep the search and hashing callees out of line. The code
independently models the inline decision here. Only the tests run with
fixture callbacks. The object uses opaque price and combine boundaries,
which cannot supply financial results. Initial generation used
`python3 "$P/verify.py" --write`, `python3 "$P/register.py"` and
`make catalogue`.

## Evidence

[Target disassembly](target.asm) spans the complete .eh_frame FDE at
ELF VA [0x3bf61d0,0x3bf6514), file [0x3bf51d0,0x3bf5514). The spot
valuation fold at 0x3bf4cb0 loads r13 from GOT 0x64e78d0 at 0x3bf4db2
and calls r13 at 0x3bf4e3b. It supplies the clearinghouse, token index
and context. Its zero-result branch bypasses the conversion call.
This supports the risk allocation and inferred price role. Both metadata
locations name spot_meta.rs, which alone would not establish ownership.

* Zero token returns zero. At receiver +0x58, +0xa0, +0x130 the map
  layouts and ordered probes coincide with the registered book-chain
  check 0x3c09af0 relative to +0x58. The two 24-byte buckets have
  key/value at +8/+16. The third is 120 bytes, key at +112. A successful
  chain with third row +48 equal to the first value suppresses pricing.
  Empty, single-key miss and failed probes continue to 0x3bf638d.
  Three hashes call 0x47172c0 and the core lookups call 0x3ed2180 twice
  then 0x3ed2b10. The bounds checks use indexmap/src/map.rs:762:26.
* Token rows at +0x30/+0x38 have stride 344. Their +88/+96 pair lists
  index 32-byte rows at +0x18/+0x20. The first pair whose word at +8
  is zero wins even when later in the list. The direct tail at 0x3bf6406
  uses GOT 0x64e4e90 → 0x3c11570. Invalid tokens unwrap at
  spot_meta.rs:119:33 and bad pair indices panic at 590:25.
* Failing a direct match, only the first pair selects an intermediate
  token. An empty first list or a second scan without a direct match
  gives zero. The calls at 0x3bf6481 and 0x3bf648f read the intermediate
  pair then the original first pair. The tail at 0x3bf64ab passes these
  two results, first pair index and receiver+0x10 to 0x3c201e0.
  Price scale and arithmetic live across this boundary.

## Implementation and comparison

[Offline run](offline.log) and [records](records.json) cover one complete
836-byte target and a reproducible 836-byte Rust function. 754 bytes are
raw equal. The only masks are 19 actual four-byte object RELA fields
(PLT32, PC32 and GOTPCREL). Their signed target displacements are checked.
747/760 other bytes agree. **Zero raw or relocation-qualified windows.**
The 13 differences span 11 instructions in 0x3bf638d..0x3bf6459. The
compiler uses r9 for the token count, r8 for the base, then r9/r8 for the
second list pointer/count. The target uses the opposite allocation. The
comparison keeps every differing byte. Capstone independently checks the
operand explanation and the lengths and mnemonics of all 217 instructions.
GNU readelf gives 32 identical relative CFI rows.

Changing the scan to a for loop or find-before-copied, passing a Vec
reference, and changing helper inline hints did not clear the register
difference in exploratory builds. The retained run rejects an opcode
flip, changed call displacement, last-byte flip and shifted window.
Rust controls cover zero, single- and multi-row suppression, direct
priority, intermediate read order, empty and cyclic paths and both bounds
failures. These fixtures exercise the reconstruction only.

## Limits

The value layout represents observed offsets. The names and original types
remain inferred. Panic file placements, helper implementations, vtables
outside the window, complete unwind encoding, link layout and other callers
remain unverified. No gate change. Next compare the allocator decisions
with the caller and price helpers built together under ThinLTO.

The registered window is a same-extent comparison with 13 non-relocation
register differences, not a match. Its label says "unmatched same-extent
candidate", as the catalogue test requires for every row that is not
relocation-qualified.

## RE-007 #3916 · Offline replay at two checkout roots

On b911b79cf6, rustc 1.95.0 reproduced the saved function bytes but
a direct `records.json` comparison failed. Two offline builds per root
isolated the report drift to compiler disambiguators at six PLT32 fields.
The [object checks](spot_object_witness.py) require the exact E8 call encoding,
-4 addend, symbol stem, unique function definition, helper code and
outgoing relocation evidence before restoring a name ending in a copy.
Repeated symbols must map one to one. The entire restored JSON must
match the archived digest and file. [Replay log](replay.log) records
both fresh report hashes and names plus corruption controls.

The six differing fields refer to three concrete IndexMap functions.
The hash helper at +99, +240 and +376 is 355 bytes. The 244-byte
`get_index_of` helper at +115 and +256 differs in code from the 244-byte
helper at +392. Swapping the latter pair fails verification even though
their outgoing relocation lists agree. The original 13 differences outside
relocations remain. No byte or qualification change.

These helper fingerprints compare current source objects across roots.
The original packet retained the caller and report, not the old helper
objects. They do not establish target helper identity or add gate credit.
