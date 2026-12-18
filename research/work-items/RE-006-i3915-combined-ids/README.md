# RE-006 #3915 • which IDs enter the combined cancellation vector?

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 477650459f. Two unmatched candidates, no window registration or gate.
Static ELF VAs, half-open .text ranges. The [selector comparison](../RE-006-i3915-cancel-selector/README.md)
checks the outer direct edges. This packet follows the nonzero mode
into both vector constructors.

| Constructor call | Complete collector FDE | LSDA |
|---|---|---|
| 0x53483fa | 0x5b712f0..0x5b716be | 0x3f7a2c |
| 0x534606a | 0x5ba2d60..0x5ba312e | 0x3fab68 |

## Observations

At +0x17 a first dword of 2 bypasses the primary iterator. +0x23 calls
0x51343f0, +0x34 rejects indices at or above the slab length and +0x45
rejects tag 2 at stride 272. +0x4e takes the address of the qword at
row +240. No test of row +192 occurs. Exhaustion writes 2 at iterator
offset zero. +0x5d reads the secondary iterator at offset 80. A value
of 2 selects a two-span walk at stride 224, 3 indicates absence and
the tree calls 0x513dd30 at +0x70. The first accepted element drives
allocation. Capacity is at least four and uses the remaining secondary
length plus one, saturating on overflow. The deque case uses shifting
and multiplication by 0x6db6db6db6db6db7 to divide aligned byte counts
by 224. The 152-byte iterator is copied at +0x1ab. The repeat loop
calls both iterator helpers at +0x1e3 and +0x242 and reserve at +0x348.
The empty result stores (0,8,0).

## Interpretation and negative result

[state.rs](state.rs) uses the repository MIT L1Map and the same allocator
projection as the selector. An out-of-line primary advance and separate
key copies before chaining reduce the earlier 1481-byte candidate to
974 bytes. The wrapper is a call boundary hypothesis. Its ABI and machine
code have no equivalence claim. The projection returns potentially repeated
IDs in primary then secondary traversal order before outer set construction.
The actual payloads and type names remain open.

[compare.py](compare.py) builds twice, requires the full STT_FUNC extent
and checks real RELA entries against call opcodes. The two unplaced
comparisons each have **902/974 equal bytes**. Eleven four-byte fields
cover 38 differences. Each has 34 further differences at the offsets in
[offline.log](offline.log). All changed instructions outside RELA exchange
r14 and r15 in the decoded operands with identical sizes and mnemonics.
This diagnosis earns no credit. No machine bytes are changed. Destinations
remain unplaced, including memcpy, allocator, cleanup and unwind calls.

Both linked FDEs match all 63 instruction bytes after the 21-byte header
and augmentation. The objects have four additional zero DW_CFA_nops.
Both 28-byte exception tables match exactly. This omits linked CIE,
personality and section placement. Five controls per target reject a
missing relocation, prologue flip, truncated body, CFI flip and LSDA flip.
The probe test covers empty input, out-of-bounds indices, both secondary
variants, skipped tags, inclusion despite the boolean exclusion field,
duplicates and ID extremes. It runs only the Rust model.

## Reproduce

From the repository root on Linux x86-64. The verifier uses ThinLTO,
overflow checks, PIE, 256 codegen units, save-temps and inline threshold 80.

```sh
d=research/work-items/RE-006-i3915-combined-ids
cargo +1.95.0 test -j4 --offline --locked --manifest-path "$d/Cargo.toml" --target-dir work/comb-tests
python3 "$d/compare.py" >work/comb.log
diff -u "$d/offline.log" work/comb.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Next test a separate primary iterator crate boundary and compare 0x51343f0
before placing either primary call.
