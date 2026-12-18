# RE-001 #3906 · Locus account abstraction sets

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 98d620e7ae. Which set element distinguishes these two map
readers from [the SpotClearinghouse pair](../RE-001-node115-spot-pmr-27dc7f0)?

## Evidence

ELF virtual addresses with half-open .eh_frame extents. [locus.py](locus.py)
checks both outer chains. The field strings loaded at 0x1ac88fe and
0x1f7f383 identify Locus. Calls from 0x1ac8460 at 0x1ac9585 and
0x1acb44a reach the MessagePack caller. A call from 0x1f7e100 at
0x1f7ede9 reaches the JSON caller.

| Format | Caller / call | Visitor | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| MessagePack | 0x1a93c90 / 0x1a93e73 | 0x27d7d30..0x27d814a | 979/1050 | 978/978 |
| JSON | 0x2d96820 / 0x2d96911 | 0x27f94f0..0x27f983a | 780/842 | 778/778 |

The JSON row at 0x1dca3c0 calls 0x1e39250. Its element reader
0x2417d70 reaches 0x23c6720 through both 0x1e21fc0 and 0x1deba10.
The error path there loads an ordered list of seven names at
0x642f400. [offline.log](offline.log) records all seven strings and
addresses. We resolve their object relocations independently and
compare each name and length. The 0x2443a40 iterator reads a leaf
length at +186 and frees 288-byte internal nodes. With eleven slots
this supports 16-byte elements. The outer hint cap is 21845, the
tree is at row offset 24 and the stride is 48, as in the spot pair.

## Implementation and comparison

[The local enum](src/lib.rs) follows the
[RE-008 model](../RE-008-alt-pair-contexts/harness/l/src/pairs.rs)
with the state decoder's Perp, Spot, Token and Pdi types. The field
and original Rust names remain inferred. The MessagePack and JSON
visitors were 797 and 575 bytes with six codegen units. Sixteen
give both full extents.

Two clean builds yield two relocation-qualified bodies, zero raw
matches and 1759/1892 raw bytes. 1756/1756 bytes outside 34 four-byte
PC32, PLT32 and GOTPCREL fields with addend -4 agree. [census.json](census.json)
records every operand, body digest, CFI and 120 matching LSDA bytes.
[The shared comparator](../RE-001-node115-spot-pmr-27dc7f0/sets.py)
rejects opcode, cap, offset and stride mutations. Changing a builder
displacement passes masking but fails destination validation.

Across both packets four distinct FDEs have **two** source body hashes.
Each build emits its own typed symbols and binds its own relocations.
In particular 0x2443a40 and the spot iterator at 0x2444c50 are
938 and 834 bytes respectively. Both compare against their own
instantiation. No extra credit for helpers, identical source shapes,
or other arms of the callers.

## Reproduce

Run from the repository root on Linux x86-64. The script prints
versions, builds twice with locked dependencies, rustc 1.95.0,
overflow checks and ThinLTO and checks both object sets. Static only.

```sh
p=research/work-items/RE-001-node115-locus-sets-27d7d30
bash "$p/check.sh" >work/locus-sets.log
cmp work/locus-sets.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

Both row readers, iteration, tree drop, vector drop and growth match
outside fields. The enum reader, both variant paths, string visitor
and tree insertion helper also compare outside fields. Three jump
tables are checked by label offsets. The builder at 0x2da1e80 is
742 bytes versus 758 compiled. Next check its handling of a duplicate
key against a separately rooted builder. The enclosing set reader,
complete call graph, data, vtables, CIE, personality and whole-ELF
identity remain open. No gate change.
