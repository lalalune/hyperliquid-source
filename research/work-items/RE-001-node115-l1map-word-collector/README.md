# RE-001 #3906 · Which duplicate does the interest-limit row collector keep?

Foundation. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 8601f56194. One complete function compared from Rust.

## Evidence

ELF VAs. In [the interest-limit path](../RE-004-interest-limit-115/),
[0x447ab80, 0x447aded) calls 0x3dc86b0 at 0x447abd3 and the collector
[0x3cc57c0, 0x3cc5978) at 0x447abe2. The checker decodes the caller
from its FDE start and checks both instructions. The collector reads
the input pointer and length at +8 and +16. Lengths below two skip
sorting. At lengths 2 through 20 the call at 0x3cc5847 reaches
0x436ca00, which compares first words as unsigned integers and shifts
16-byte rows only on strict inequality. Longer inputs call through
0x64e9230, relocated to 0x36f0b40.

At 0x3cc5861 equal first words branch to 0x3cc5880. The later row's
second word replaces the earlier value while the older row is copied
over the later slot. The remaining loop repeats the exchange at
0x3cc589b and copies distinct rows forward at 0x3cc58ce. The test at
0x3cc58e3 uses the resulting length. At most 64 rows become a deque
with head zero and a call to 0x4563240. At 65 or more, the call at
0x3cc590d constructs a tree and the result starts with the high bit set.

## Implementation and comparison

[rows.rs](rows.rs) adapts the MIT [star collector](../RE-001-node115-residual-star-collect/rows.rs)
to an owned vector and two u64 words. The stable sort and whole-row
swap implement last-value wins. The payload's nominal type and
signedness are unknown. [main.rs](main.rs) retains a slice caller in
the generic implementation, making the collector local to its object.
This models the input copy boundary. Calling the same constructor
directly across modules produces a 443-byte symbol including an extra
return-pointer move. The upstream sort user preserves a GOTPCREL
call to driftsort_main.

Two clean builds agree. One FDE matches outside fields. The 440-byte
STT_FUNC has 418 raw bytes equal and 416/416 equal outside four PLT32
and two GOTPCREL fields. All addends are -4. Applying the checked
bindings accounts for all bytes. Tests cover the high bit, repeated
values, lengths 0, 1, 2, 20, 21, 63, 64 and 65 after deduplication.
The checker rejects one-byte shifts, short and long extents, a bit flip
at every position and wrong symbol, kind and addend for every field.
The placed 32-byte CIE and 28-byte LSDA match. The object FDE is 68
bytes versus 64 in #115. Only the length word and four additional
trailing DW_CFA_nop bytes differ after placement. Both records appear
in [census.json](census.json) alongside raw target bytes, operands, helper
bodies and the failed control. No vtable operand occurs here.

## Reproduce

From the repository root on Linux x86-64 with Python 3, Capstone 5,
pyelftools and rustc +1.95.0. The checker builds rows.rs as a shared-sort
rlib with embedded bitcode and main.rs as a ThinLTO cdylib with 16
codegen units and saved objects. Both use edition 2024, opt-level 3
and overflow checks. See build() for exact arguments including the
direct caller control. No external Cargo dependencies. Only the
independent Rust tests run. The jemalloc ABI declarations come from
RE-001-node115-oracle-row-cleanup and remain unresolved at link time.
Initial archival used census.py --save and register.py --write.

```sh
q=research/work-items/RE-001-node115-l1map-word-collector
python3 -B "$q/census.py"
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B "$q/register.py"
python3 tools/byte_window_overlaps.py
objdump -d -Mintel --start-address=0x3cc57c0 --stop-address=0x3cc5978 artifacts/node/115/hl-node
```

## Remaining gaps

The short sort matches all 118 bytes raw. Shrink, tree construction and
long sort give 357/334, 374/375 and 295/268 compiled/target bytes.
Next check the tree constructor's own direct versus indirect sort call.
Only the collector is registered. No helper or full-link credit and no
identity gate change.
