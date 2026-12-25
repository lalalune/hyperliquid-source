# RE-007 #3916 · Predict both #115 question-set JSON writers from their peers

Linux x86-64 hl-node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on `989d665b6bf56d0d1cff0bdaa12b744fb720b766`.
Worker new23-risk-470. Static ELF analysis only.

## Result for integration

The [existing set packet](../RE-007-risk-question-sets/) checks destinations
against a fixed table after masking RELA. Can disjoint code select those
bindings independently, including which of two registered u64 writers to use?
Yes. These are placement upgrades for the two existing dependency rows only.

| ELF VA, exclusive end | unlinked equal | differences | predicted equal |
|---|---:|---:|---:|
| 0x4666160..0x4666681 | 1218/1313 | 95 | 1313/1313 |
| 0x4644880..0x4644da1 | 1220/1313 | 93 | 1313/1313 |

No new physical bytes or gates. No edits to Rust, registries or other packets.
The single main.rs already exercises both newtypes through serde 1.0.229
derive, serde_json 1.0.154 PrettyFormatter, itoa 1.0.11 and tikv-jemallocator
0.6.0. The root functions retain extra specializations for code generation.
The two actual tests cover duplicate elimination, ordered unsigned endpoints,
empty and singleton sets. They do not exercise error exits.

## Observations and method

* The two 1753-byte pair writers 0x466e1a0 and 0x4649b80 call the five-
  and four-field parents at +0x33c. Their decoded references agree on 11
  roles. In particular +0x255 selects 0x3d169d0 in both. The two 589-byte
  MessagePack collect_seq peers 0x417c7e0 and 0x4175b60 independently
  supply the B-tree next call at +0x133 to 0x37c4aa0. See the
  [MessagePack parent evidence](../RE-007-node115-risk-question-rmp/).
  The verifier checks all four direct helper bodies against registered
  RE-002 hashes and FDE sizes, plus memcpy GLOB_DAT and three RELATIVE slots.
* The parent at 0x3c0c1e0 calls the two subjects at 0x3c0c2b6 and
  0x3c0c2dc. The second is also called at 0x3c03ce1. Rust parent
  relocations select the same split. We infer o and so from this order
  and prior key evidence. Both sets have identical unlinked instructions.
  The split alone cannot identify original types.
* replay.sh rebuilds with the prior ThinLTO limit 70. The initial build
  had an 88-byte local filename versus 59 in #115. The explicit serde_json
  path remap reproduces the file bytes. prove.py follows each object's
  own PC32 symbol and nested R_X86_64_64 reference, checking the full
  three 24-byte Location records, path and panic message. Line and column
  distinguish the overflow sites even though the peers reverse their order.
* Before comparing the subjects, both peer groups must agree. No subject
  displacement supplies a binding. Each compiled body must equal its prior
  bodies.bin slice. Compare 1217 ordinary bytes and 24 separate signed
  four-byte expressions S + A - P per body, using the GOT slot for
  GOTPCREL, direct destination for PLT32 and data VA for PC32. No masks
  remain, neither input is patched. This is arithmetic placement at known
  addresses, without a new linked executable. The log includes object
  hex, ELF relocations, raw difference offsets and decoded xrefs.
* Actual .eh_frame extents, contiguous decoding and internal direct jump
  destinations are checked. Each subject has 319 instructions and 44 direct
  jumps. Replacing only the writer binding with the registered 0x4301950
  leaves offsets 731, 732 and 733 wrong in each. Flipping the first opcode
  and each of 24 field low bytes separately in in-memory comparison inputs
  rejects all 50 mutations. No new CFI, runtime, whole-node or helper closure
  claim. The parent bodies themselves remain outside this placement proof.

## Evidence

Change types: non-ui

Test results: make doctor passed. make verify failed on the untouched
src/node115-frame-stream/src/lib.rs packet digest on the tested base
(file SHA-256 444848d7240b7484333095a113e53ca8ed2f3fdcf978c75c1bb87af6a72779be).
An earlier checkout f9da05f51b failed on agent-erase-state/nonce.rs and
ef3b0818fe passed. Full suite and GitHub checks left to integration.

Proof of change: replay.sh builds and tests the locked crate offline with
two jobs. prove.py independently predicts 188 formerly different bytes.
Run from the repository root with a dedicated work/r470-map target directory.

Runtime logs: [offline.log](offline.log) captures replay stdout including
compiler versions and both passing Rust tests. Cargo diagnostics go to stderr.
Symbol hashes may vary with build paths. The replay comparison below was
byte-stable here.

```sh
p=research/work-items/RE-007-node115-new23-risk-470-proof
bash "$p/replay.sh" >work/r470-replay.log
cmp "$p/offline.log" work/r470-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
