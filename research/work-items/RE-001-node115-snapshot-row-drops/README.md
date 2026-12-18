# RE-001 #3929 · Drop glue for snapshot rows

Foundation allocation, dependency rust-core. Linux x86-64 hl-node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 7b3b0d7b89634e1719a26e6a85e25bc9757b8395. Static only.
Can the missing destructors behind the map and deque arms of the
[L4 snapshot path](../RE-012-i3921-save-l4-snapshot-dispatch-twins/README.md)
be reproduced as Rust drop glue? All four complete FDEs match the compiler
outside relocation fields. No gate change.

## Observations

All addresses are ELF virtual addresses, with exclusive ends. Each start
has empty attribution in the S3 residual ledger. The counts include direct
calls and tail jumps decoded from the caller FDE. Indirect callers remain
unknown. See census.json for instruction bytes, FDEs and every edge.

| FDE | Probe | Direct references | Raw equal | Equal outside fields |
|---|---|---:|---:|---:|
| 0x1c5e2e0..0x1c5e3dc | Choice | 4 | 222/252 | 220/220 |
| 0x24389b0..0x2438aac | Choice | 2 | 221/252 | 220/220 |
| 0x2312e20..0x2312f1c | Entry | 3 | 221/252 | 220/220 |
| 0x24b66c0..0x24b67bc | Entry | 6 | 220/252 | 220/220 |

- The map destructor at 0x247cc70 calls 0x24389b0 at 0x247ccfe.
  Its cleanup loop at 0x2433170 multiplies by 56, adds the eight-byte
  node header and calls the same function at 0x243317e. Another caller
  0x1cde9f0 reaches 0x1c5e2e0 twice. Its LEA at 0x1cdf579 addresses
  Location 0x641fa70 for alloc/src/collections/btree/node.rs line 367
  column 9 via a dynamic relative relocation.
- The deque destructor at 0x24fbeb0 calls 0x24b66c0 four times. Its
  cleanup at 0x24af416 advances by 80 bytes and calls at 0x24af41d.
  The two Entry functions read the first capacity at +24. The two Choice
  functions read it at +0. All compare against signed minimum plus two,
  release a byte buffer when allocated, then walk a vector at stride 88.
  The inner discriminator selects either a tree at +8 or a buffer with
  allocation size capacity times 32. Cleanup calls 0x230e5c0.
- The machine-code search over all same-size FDEs finds both Choice
  instances and three Entry instances. 0x2783ba0 already has rust-core
  attribution in the ledger and is excluded. Each registered pair has
  identical resolved destinations, including all four deallocator
  references. Two compiler sections occupy 504 bytes in bodies.bin.
  The four distinct target extents contribute 884/1,008 raw bytes and
  880/880 outside 32 relocation fields. Zero whole functions are raw equal.

## Interpretation and limits

The compiler labels both shapes core::ptr::drop_in_place. The independent
probe uses a two-niche enum carrying String, Vec and a scalar, nested in
a 24-byte-prefixed entry. The inner row uses the repository L1Map with
a representative u64 key and three-word value. These choices reproduce
cleanup. Exact types, field names, enum meanings and the other scalar
contents remain unknown. Snapshot use is inferred from the linked packet
and the two destructor edges. No first-party byte credit is requested.

The verifier requires a complete STT_FUNC and target FDE at each root.
It compares the FDE CFA program after stripping zero padding, the range
and all 32 LSDA bytes. It does not identify the personality implementation,
prove CIE equality, or recover whole-program exception behavior.
Only object RELA fields with addend -4 are masked. The four-byte offsets
are 49, 73 (50, 74 in Entry), 85, 161, 205, 234, 242 and 248. They bind
in order to free, free, tree, free, row, free, resume and panic. GOTPCREL
bindings check the dynamic slots, PLT32 bindings check the direct targets
and the resume stub import. The tree PC32 location resolves to
alloc/src/collections/btree/navigate.rs line 600 column 48.

The four-unit build matches the 39-byte row cleanup. Its 845-byte tree
destructor at 0x2474870 differs in 14 unmasked positions. A separate
three-unit build reproduces the tree with 821/845 raw bytes, all six
references checked and the same symbol. Both comparisons are retained
in helpers with their raw bytes. Neither helper receives new credit.
A single build matching the entire graph, transitive runtime callees,
full data and unwind identity, and whole-ELF placement remain open.
Next check whether using the enclosing map and deque together reproduces
the tree instruction ordering in the same build.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0. Use the cached locked jemallocator
dependency of the upper-struct-drop-glue harness. The verifier records
source hashes and compiler commands. It builds probe.rs twice per
positive configuration using ThinLTO and overflow checks, with
`--cfg prefixed` for Entry. The linker is true and no probe runs.
The 16-unit controls emit 268 bytes for both layouts. A one-bit opcode
change, a shortened symbol and a layout swap fail. Every root displacement
mutation still passes masking and fails the separate destination check.

```sh
p=research/work-items/RE-001-node115-snapshot-row-drops
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

For initial generation use `python3 -B "$p/census.py" --generate`.
For registration use `python3 -B "$p/census.py" --register` followed by
`make catalogue`. The packet uses the census registrar and moves only
its four new records to dep-rust-core-02.json. See offline.log for replay.
