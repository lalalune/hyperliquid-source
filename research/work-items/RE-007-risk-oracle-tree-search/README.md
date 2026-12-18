# RE-007 #3916 · What key does the reference oracle search at 0x35bf030?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8ae4bbff0a. Component risk, dependency rust-alloc.
The [reference-oracle decision](../RE-007-node115-reference-oracle-boundaries/)
pins the direct call at 0x366f9cf. This packet closes its tree search
and tests the competing key and value layout hypotheses.

## Evidence

All coordinates are ELF VAs. The complete .text FDE [0x35bf030, 0x35bf182)
maps to file [0x35be030, 0x35be182). A scan of .text for E8 rel32 to
that start found four hits, each decoded from a caller FDE boundary.

| Caller FDE, end excluded | Call | Observation |
| --- | --- | --- |
| 0x366e7a0..0x366ebd1 | 0x366ea2c | 0x366eaa5 multiplies by 56 and 0x366eab1 adds 184 |
| 0x366f900..0x366fbe4 | 0x366f9cf | 0x366f9e4 and 0x366f9ed use the same stride and base |
| 0x3cc6240..0x3cc62e9 | 0x3cc626a | Shared tree lookup |
| 0x3cd31a0..0x3cd354c | 0x3cd340a | Entry path also uses this specialization |

The [entry comparison](../RE-008-i3928-l1map-entry-3cd31a0/) proposed
a 20-byte key with a 48-byte value from a 72-byte row. At 0x3cd31b1
R15 receives RDX. At 0x3cd33ea and 0x3cd33ee a 16-byte load and store
copy the key to stack +16. RCX points there at 0x3cd3405. The four-byte
loads from R15+1 and R15+4 at 0x3cd342a and 0x3cd342e overlap. Neither
reads beyond byte seven. The qword at stack +24 supplies the upper
eight bytes at 0x3cd343b.

The callee tests the low bit of byte zero at 0x35bf03f. The even path
compares tags then byte one by subtraction. The odd path compares tags,
the unsigned qword at +8 and finally byte one. Both paths step by 16.
They read the node count at +0x322 and descend through edges at +0x328.
The callers and the compiled search therefore support **16 key bytes
and 56 value bytes**. The earlier 72-byte row size remains consistent.

## Implementation and comparison

[search.rs](search.rs) instantiates the Rust 1.95.0 standard library's
BTreeMap methods with a two-case key and a seven-word value stand-in.
The key follows the [ReferenceOracleKey hypothesis](../RE-001-node115-state-json-readers/harness/l/src/oracle_hip3.rs).
The [earlier search study](../RE-002-node115-btree-search-keys/)
reproduced related layouts for one- and five-word values. No Cargo graph
or external dependency is needed. A single-CGU object probe inlined the
search. ThinLTO with 256 CGUs retained the separate functions.

Two clean builds each emitted mutable and immutable searches. Both
symbols reproduce all **338/338 raw bytes** of the one FDE and all
eight decoded CFI rows. The comparator requires no object relocations,
no target LSDA and no external branch, call or RIP-relative operand.
There are no masks. [search.bin](search.bin) is the immutable symbol.
[records.json](records.json) includes both names, input and output
hashes, row rules, xrefs and the complete negative build body.

Using six words instead of seven keeps the extent and changes offsets
33–34, 177–178, 196–197 and 301–302, the node count and edge displacements.
The comparator also rejects all 338 single-byte flips and both one-byte
extent errors. [offline.log](offline.log) contains the raw comparison.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and GNU readelf 2.42. Rustc flags and version are in the
log. Temporary builds use a no-op linker. No executable runs. Initial
export adds `--write` and registration is followed by `make catalogue`.

```sh
p=research/work-items/RE-007-risk-oracle-tree-search
taskset -c 0-3 python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
make verify catalogue-check
objdump -dw -Mintel --start-address=0x35bf030 --stop-address=0x35bf182 artifacts/node/115/hl-node
```

The [owner table](../RE-001-node115-function-owners/) leaves this
shared function unknown because callers differ. The risk allocation
follows the confirmed reference-oracle caller. One raw-equal dependency
window, zero normalized-only or unmatched windows, no first-party
credit or gate change. Exact type names, mutability, field meanings,
indirect callers, raw unwind encoding, whole-ELF placement and caller
equivalence remain open. Next check the +48 price-shaped read of this
56-byte value at 0x366eac8.
