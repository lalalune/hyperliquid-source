# RE-009 #3910 · Archive index, point read and key references

Static comparison with Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. The target and the comparison links were
never executed.

**All 140 immediate fields of nine windows pass the unchanged
[storage reference check](../RE-009-i3910-storage-reference-check/verify.py).**
The previous records had 128 equal fields, 12 `other` and three fully equal
windows. All prior equal fields keep their classes. The 12 new `code` results
come from calls in one linked Rust build. Seven roots use that build and two
unchanged sibling constructors use a separate build. The nine functions
contain 3,810 bytes. A separate placement experiment predicts all 3,810
bytes with the nine target bodies hidden. Four cleanup choices use a
locality assumption.

| #115 root | Source of old record | Bytes | Old | New | Newly matched destinations |
| --- | --- | ---: | ---: | ---: | --- |
| `0x1696db0` | archive-index | 78 | 6 | 6/6 | Already equal |
| `0x2697f20` | prefix | 224 | 6 | 7/7 | Concatenation |
| `0x26985d0` | archive-point | 398 | 13 | 15/15 | Checked block reader, Base64 |
| `0x2698760` | archive-index | 950 | 31 | 35/35 | Two concatenations, transaction lookup reader, Base64 |
| `0x2698b20` | archive-index | 1,041 | 33 | 36/36 | Two concatenations, Base64 |
| `0x2698f40` | archive-point | 394 | 10 | 11/11 | Height key |
| `0x26990d0` | keys | 241 | 10 | 11/11 | Block prefix |
| `0x57c4620` | archive-point | 240 | 8 | 8/8 | Already equal |
| `0x57c48f0` | archive-point | 244 | 11 | 11/11 | Already equal |

[records.json](records.json) covers exactly the old `archive-index`,
`archive-point`, `prefix` and `keys` records. The historical records and
registry stay in place. The new classes are 57 `code`, 7 `data`, 1 `table`
and 75 `symbol`. We count no new windows. The comparisons establish
immediate references only. Native dependencies retain their owners. No
claim is made about a unique Rust source, complete transitive equivalence,
exception tables, an executable full node or a storage milestone.

## Which code the Rust link actually calls

[compile.sh](compile.sh) works on scratch copies. It starts with the
[archive index driver](../RE-009-node115-archive-index-read/probe.rs),
[point reader patch](../RE-009-node115-point-reader-shape/point-match.patch)
and [generic table lookup](../RE-009-i3910-archive-number/lookup.patch).
Both table specializations read a pinned value. The key combines the
prefix and hash, then concatenates the result with an empty segment.
The height lookup takes a prefix and appends the eight-byte big-endian
height. The decoder error path formats the input as Base64. Failure
layout follows the earlier comparison harnesses. Unconstructed enum
variants and compiler retention calls are assumptions of the harness.

The `native` comparison uses the Rust [checked archive
probe](../RE-009-i3910-decode-reference/probe.rs) with its admission and
tag modules and an archive library rebuilt from the current `wire.rs`
(SHA-256 `d89c10e552ece7c2e063ba53bcf0e1366009bdd33a030a48c018b6d9c85c250d`).
`Prefix` belongs to the reader module. Its length assertion follows the
table code. A variable-sized concatenation keeps the general slice path
live. Two private functions call Base64 0.20.0. The scratch copy adds
`#[inline(always)]` on the existing `encode` and `encode_engine` lines.
The unused alternative stored decoder is outside the selected chain.
The constructor is inline and the probe retains the real
`DB::get_pinned::<Vec<u8>>` address.

Rust 1.95.0 built the four-unit probe and driver with ThinLTO, overflow
checks and optimization level 3. [rebuild.sh](rebuild.sh) locates the
codegen unit defining `BlockReader::point` by symbol. It runs LLVM 22.1.2
`opt -passes='thinlto<O2>' -inline-threshold=250` and `llc -O3` on the
entire unchanged post-import bitcode of that unit. This keeps the reader
calling convention that the ordinary level-3 build changed. The original
LLD response must first reproduce the original link byte for byte. The
same response then links the replacement **whole compiler unit**. No
instruction, IR body or relocation was transplanted. No node addresses
or operands are inputs to compilation or linking.

[capture.py](capture.py) reads x86-64 ET_REL objects and the actual
LLD PIE with `--emit-relocs`. For every matched function it verifies
the symbol and extent, unrelocated bytes and field inventory, resolves
the linked PC32, PLT32 and GOTPCREL transfers, and compares the reached
function with the recorded normalized compiler body. [links.json](links.json)
gives file digests, symbols, offsets into [object.bin](object.bin) and
[linked.bin](linked.bin), relocation addends, import resolutions and
linked child hashes. The binary slices contain compiler output. The
selected roots have 11 PC32, 50 PLT32 and 79 GOTPCREL fields of four
bytes each. The other 3,250 bytes agree without normalization.

The link check identifies the exact reached instance for all 12 original
disputes and three already agreeing edges between recorded functions.

| #115 destination | New calls | Old and new sizes | Rust link evidence |
| --- | ---: | --- | --- |
| `0x231fef0` | 5 | 406 → 392 | All five calls and the prior height-key call reach the same slice concatenation. The second 392-byte instance is unused by these calls. |
| `0x1968f20` | 1 | 11,803 → 12,255 | The stored reader reaches the checked MessagePack specialization. |
| `0x1a17fb0` | 1 | 5,425 → 5,436 | The lookup reader reaches the transaction specialization. |
| `0x26e2a80` | 3 | 12 → 430 | Two table calls reach one encoder and the reader calls a separate equivalent encoder. |
| `0x26990d0` | 1 | 244 → 241 | Point read reaches the reader's own key constructor. |
| `0x2697f20` | 1 | 227 → 224 | The height key calls that reader's prefix constructor. |

## Independent placement and ambiguity

The original `refs.windows` classifier reads node destinations for
comparison. We discard its target-derived `body`. [blind.py](blind.py)
takes the unrelocated Rust functions and strips the record fields to
offset, relocation kind, addend delta and compiled referent. It sees a
node image with all nine FDEs overwritten by `0xcc`. It refuses reads
overlapping them. Code matching compares the entire same-size FDE
after masking the compiled referent's own four-byte fields. The target
imports and dynamic relocations come from ELF tables. Native names
reuse the jemalloc and RocksDB maps of the earlier placement studies.
These maps identify symbols. The Rust fixture has genuine jemalloc
and unresolved RocksDB imports.

[predictions.json](predictions.json) gives the offset, rule, count and
predicted effective address for each signed operand. For GOT references
this is the slot address. For duplicate code it counts body candidates.
For observations it records the number of comparison sites or table
elements. [placed.bin](placed.bin) is the concatenated prediction in
increasing root-address order. Its SHA-256 is
`c34949a28468f28df1b09a264db6644a644c946f05a3e30e3e9254eef5fc924a`.

* 35 fields use a single normalized function. The 75 symbol fields
  use 50 native bindings, 7 import slots and 18 PLT entries.
* The three shard names follow the name pointers and sizes selected by
  `0x1696b90`. Three format references agree with `0x29b0880` and
  `0x2c7f720`. Seven short-buffer sites in `0x1a17fb0` agree on the
  EOF descriptor. The switch at `0x26985d0` has one relative table in
  `.rodata` whose entries all land on the compiled arms. The number
  decoder has two copies. Four calls from `0x1a17fb0` select one slot.
* For four calls into the hidden roots, `0x2698000` supplies the two
  endpoint calls, prefix and decoder, and `0x51eb190` supplies the other
  prefix. The caller's compiled child hash must match the hidden
  compiler body. Nine diagnostic references reuse the typed error
  path at `0x26a4020`. Two neighboring constructors at `0x57c4710`
  and `0x57c4870` agree on the 406-byte concatenation and 48-byte
  cleanup for the four sibling references. These rules assume related
  operations in nearby functions share the same specialization.
* **Four local drops remain conditional.** There are 119 copies of the
  48-byte cleanup outside the nine roots. In `0x2600000..0x2700000`,
  the aligned 1 MiB region containing the four calls, seven disjoint
  E8/E9 shapes lead to these copies. Four E8 sites immediately set
  RDI from the stack. They all name `0x26a9b50`, also the nearest
  matching copy to each root. Of the other three, one agrees and two
  select `0x26abed0`. This byte-shape census does not establish every
  instruction boundary. The locality and argument-form rule predicts
  correctly here. The helper body alone cannot choose a unique address.

## Negative results and limits

[all-rows.json](all-rows.json) preserves every matched root in each
link, including regressions. The `omitted` build leaves out the inline
constructor annotation and the pinned-read address retention. It
resolves the same 12 disputes but loses three previously equal calls to
`0x2a0d810`. The 576-byte `get_pinned` exchanges two adjacent XOR
instructions. Offsets `+0x1a4`, `+0x1a5`, `+0x1a6` and `+0x1a8` differ
after masking. Its result is 118/121. The ordinary 16-unit `siblings`
build reaches 113/122 across seven matching roots, including its two
fully matching key constructors. Its point reader reaches the 244-byte
constructor, and its decoder, encoder and four table concatenation
edges differ. No field from that reader replaces a field in `native`.

[children.json](children.json) keeps the additional decoder,
concatenation and encoder matches separately. A `code` result uses the
old candidate search. It can accept a unique template even where that
function's children differ. The current native link scores 135/172 for
the 12,255-byte archive reader. The [dedicated decoder
study](../RE-009-i3910-decode-reference/) gets 163/172. Its stronger
comparison stands. The 5,436-byte transaction reader has 72/83 with
11 source-position differences. Each 392-byte concatenation has 8/9,
with a different `RawVec` reserve helper at `+0xfc`. Both 430-byte
encoders have 15/15. The comparison does not add these counts to the
nine roots.

## Reproduce

Run in the repository root with the exact local artifact and Python
with NumPy. The build also needs pyelftools, the offline Cargo sources,
Rust 1.95.0 with LLVM tools, GNU patch, sed, nm and tar on Linux x86-64.

```sh
p=research/work-items/RE-009-i3910-index-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
nice -n 18 bash "$p/rebuild.sh" work/index-reference-rebuild
```

Use a fresh work directory. The script updates the lock only in the
scratch graph and then uses `cargo build --offline --locked` with one
job. `NATIVE_DEPS` may point to the matching `release/deps` of
[RE-009-i3910-value-drops](../RE-009-i3910-value-drops/) to reuse
the dependency graph. Native libraries are empty archives and the link
allows unresolved external symbols. **Do not execute these links.**
The build used Serde 1.0.228, bytes 1.11.1, RocksDB 0.21.0,
Alloy consensus 2.1.1, rmp-serde 1.3.0 and tikv-jemallocator 0.6.0.

[build.log](build.log) records the Linux build with cached dependencies,
script and input digests, the exact original LLD replays, the three
links, warnings and all compared counts. Build paths are shortened.
The selected records agree across two scratch paths even though the
link addresses differ. [offline.log](offline.log) records the local
replay. It checks every original and candidate record including the
negatives with the unchanged `verify.check`, rejects 12 corruptions
and obtains identical predictions after poisoning all nine roots with
`0x5a` before constructing the blind view. A changed nearby stack call
to the rival cleanup is one of the rejected controls.
