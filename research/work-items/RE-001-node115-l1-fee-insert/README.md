# RE-001 #3929 · FeeUserState reader, tuple, cleanup and insertion

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF addresses and exclusive ends. Harness baseline 69bba5c980,
with the [user insertion control](../RE-001-node115-l1-user-inserts/README.md).
Can the fee layout inferred from byte sequence visitors also explain
the pair decoder, result cleanup and hash table stride?

## Observations

The [paired map census](../RE-001-node115-l1-oid-pairs/families.tsv)
assigns two visitors to the same parent 0x4b28ef0. Its 2,433 bytes
match the compiled MessagePack reader outside relocations. Its two
direct calls select different decoding paths.

* Sequence visitor 0x4ee2880 calls 0x4aae500 at 0x4ee2a01 and then
  0x4ef16f0 at 0x4ee2b3b. The tuple reader calls 0x4b34790 at
  0x4aae9a9 and has three calls into 0x4856fc0 at 0x4aaf1b5,
  0x4aaf1c7 and 0x4aaf1d9.
* Copied-byte visitor 0x4ee2410 calls the same insertion at 0x4ee26d5.
  Both visitors also call the capacity helper 0x4efeeb0. Their object
  and target lengths differ, 1268 versus 1102 and 1280 versus 1127.
* The insertion copies 224 bytes at +0x37 and uses a 256-byte bucket
  stride. The earlier model copies 240 bytes and uses a 272-byte stride.
  Both bodies span 1,146 bytes. Replaying the earlier model against the
  target rejects 52 differences outside the relocation masks.

## Inference and results

[build.sh](build.sh) uses the MIT harness from the earlier comparison
and the same out-of-line generic hash operation with vendored indexmap
2.10.0. It takes the four declarations from the [RE-004 fee visitor study](../RE-004-node115-fee-state-visitors/README.md).
The fee rate map wraps four f64s with a default. The rate fields in
FeeTrial and UserFeeState use the defaulted map directly. No token
map instantiation is forced in this build. This tests the joint layout
in a different caller context. It does not establish the financial
meaning of the fields or the unique source definition.

| FDE and compiled symbol | Model | Bytes | Raw equal | Equal outside fields | Fields | LSDA sites |
|---|---|---:|---:|---:|---:|---:|
| 0x4ef16f0..0x4ef1b6a | indexmap insert_full | 1146 | 1015 | 1010 | 34 | 11 |
| 0x4aae500..0x4aaf1ec | rmp-serde tuple any_inner | 3308 | 3138 | 3132 | 44 | 6 |
| 0x4856fc0..0x4857008 | core drop_in_place of tuple Result | 72 | 58 | 56 | 4 | 0 |
| 0x4b34790..0x4b36aaf | rmp-serde state any_inner | 8991 | 8522 | 8503 | 122 | 27 |
| Total | | 13517 | 12733 | 12701 | 204 | 44 |

[fee.py](fee.py) checks each complete range against two builds,
including unwind comparisons. [census.json](census.json) keeps source
and target bytes, emitted four-byte PC32, PLT32 and GOTPCREL fields,
decoded destinations and negative comparisons. Addends are -4 except at references to later jump tables,
where the table section offset is added. Flipping one bit per field preserves
masked equality but changes the resolved destination. Outside-field
corruptions must fail. [bodies.bin](bodies.bin) contains only original
compiled function bodies. Symbol labels use GNU c++filt 2.42 in Rust
mode without crate hashes and omit build-specific LLVM suffixes.
Checks on source file references compare trailing paths and coordinates,
allowing different build prefixes.

The tuple dispatch bases are 0x89c228 and 0x89c5ac. The cleanup table
starts at 0x7f364c. For all 225 + 18 + 7 entries, applying the emitted
PC32 addend relative to the respective table start selects the same
instruction boundary as the linked signed displacement. The tuple
expectation table at 0x6498348 selects 0x5941c90 at +24, whose formatter
uses the literal `a tuple of size 2`. Cleanup tails reach 0x48722a0,
0x48756d0 and the allocator through 0x64df4a0. Insertion calls to the
172-byte 0x4e50ce0 match the compiled fee destructor outside relocations.
The direct reserve helpers and the hash wrapper also compare there.

## Nested state and Date

The initial build gives 8,980 bytes at the tuple destination 0x4b34790.
It sends the date through a NonZeroI32 numeric reader. Target +0x12d8
loads the four-byte literal Date at 0x459fd0 and calls 0x47b2390
at +0x12df. [date.sh](date.sh) adds vendored chrono 0.4.38 and uses
the [NaiveDate model](../RE-004-fees-trial-reader/model.rs).
Both builds reproduce the tuple and its linked 0x4b34790 edge. The
new model closes the 11-byte extent gap. The 2,368-byte Date reader
also matches outside its fields. Keep the 8,980-byte mismatch in
the tuple destination record as a control.

The state reader uses eight dispatch bases in the section starting
at 0x8c3f20. All 627 entries resolve to the corresponding instruction
boundaries. The reader record stores every decoded PC-relative
destination and checks the Date literal, call, dispatch entries and
panic locations. Other literals and call targets still require separate
validation. Two further comparisons fail by extent. The callee
0x4a06570 measures 7,223 compiled bytes versus 7,199 target, and
0x47e4d60 measures 1,847 versus 1,872. Both pairs are retained in
the state reader bindings.

These four entries belong to vendored crates and Rust core. They add
no first-party fee functions to the [pinned denominator](../RE-001-node115-l1-oid-pairs/README.md).
No gate change. Full helper identity, independent linked placement,
indirect callers and visitor equality remain unresolved. Next trace the two
failed callees through the state reader.

## Replay

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.33, GNU binutils 2.42 and Rust 1.95.0. The two pairs of offline ThinLTO builds
use 16 codegen units with five for alt_state_decode and no executable
link. The previous packet supplies the original negative object bytes.

```sh
make fde-index
p=research/work-items/RE-001-node115-l1-fee-insert
bash "$p/build.sh"
bash "$p/date.sh"
python3 "$p/fee.py" >work/fee-insert.log
cmp "$p/offline.log" work/fee-insert.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
make catalogue
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
