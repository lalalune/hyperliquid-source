# RE-008 #3928 · Which 32-byte key deduplication loop serves stake weights?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8e5ebcde35, staking dependency closure, static only. ELF VAs,
exclusive ends. One rust-alloc window. No first-party or gate credit.

## Observations

The [active weights trace](../RE-010-node115-withdrawal-signatures/) links
0x36c7f70 to the 72-byte iterator caller 0x3bcb550. That caller's call
at 0x3bcb5b8 enters [0x3d9b3f0,0x3d9b555), FDE 0xe62c68. Its 120-byte
counterpart at 0x3bcb810 calls 0x3d99e80 at 0x3bcb89c.

At 0x3d9b3f4 fewer than two rows bypass the scan. The packed compares
starting at 0x3d9b410 cover bytes 0..32 in adjacent 40-byte rows. On
the first hit 0x3d9b44c exchanges both 16-byte halves, then 0x3d9b472
exchanges the last eight bytes. Subsequent hits at 0x3d9b4f5 swap five
words with the last retained row. Misses at 0x3d9b490 copy the incoming
row forward. The length store is at 0x3d9b550.

## Inference and comparison

The MIT [batch 25 Rust probe](../RE-008-node115-staking-identity-batch-25/probe.rs)
stably sorts, then swaps equal adjacent rows in the predicate of Vec::dedup_by.
The last weight wins for each key. The helper alone establishes adjacent
collapse. Global grouping depends on the surrounding sort.

Both triggers lead through actual object relocations to separate map
symbols. All 359 and 398 caller bytes agree after placement of eight
fields each. The checker follows the two dedup_by symbols and tests both
destinations. Their compiled bodies are identical. On #115 only
0x3d9b3f0 matches all 357 bytes, raw, no fields or masks. 0x3d99e80
differs at 37 positions in this build. Excluded from new credit are
both previously measured callers and the sibling. The helper has no
calls, data references, vtable access or LSDA. CIE and CFI agree after
checking the FDE links separately and excluding its first 12 bytes.
See [census.json](census.json) for both original target callers, object
bytes, symbols, placements, unwind records, raw peer and difference offsets.

The trigger iterators are layout models. Their next methods do not
supply real stake records. The boundary test uses the same map and key
definitions with real inputs, comparing to ordered last-write insertion.
In this build the two collectors are 469 and 523 bytes against 1363 and
737. Tree constructors, shrink, short and long sorts, allocator and
unwinder bodies remain outside this match. The clone of the same Rust
predicate in another caller cannot identify the sibling by itself.
Next isolate which layout or compiler choice changes the 37 peer bytes.

## Reproduce

From repository root with Python 3.12.3, pyelftools 0.33, GNU binutils,
rustc 1.95.0 (59807616e), Linux x86-64. Two rlib builds with opt-level 3,
overflow checks, PIC, 16 codegen units and import limit 50. Exact flags
and source digest are in census.json. Only independent Rust tests execute.

```sh
p=research/work-items/RE-008-staking-stake-dedup-3d9b3f0
mkdir -p work
python3 -B "$p/census.py" >work/stake-dedup.log
cmp "$p/offline.log" work/stake-dedup.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3d9b3f0 --stop-address=0x3d9b555 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3bcb550 --stop-address=0x3bcb6b7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3bcb810 --stop-address=0x3bcb99e artifacts/node/115/hl-node
```

[Offline results](offline.log) include 864 cases across every key byte,
zero, one, two and up to 99 distinct keys, repeated weights and the
64/65 map boundary. Removing the swap produces a 564-byte first caller
with no dedup_by edge. Swapped destinations, shifted start, wrong lengths
and one mutation at every helper byte are rejected.
