# RE-009 #3910 · Signed block forwarder at 0x5b57860

The [Storage reference checker](../RE-009-i3910-storage-reference-check/)
accepts **11 of 11 operands** in one Rust caller. This retains all eight
matches in the [previous build](../RE-009-i3910-writer-reference/),
including both typed row writers. The three improvements concern the
transaction key, header cache and unwind cleanup. This is one existing
406-byte FDE, 0x5b57860..0x5b579f6. No new coverage or ownership claim.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. The captured artifact and the inspection link were
never executed. The result is local to these direct references. Deeper
code differences remain.

| Field | #115 destination | Previously compiled | Now compiled | Independent evidence |
| --- | --- | ---: | ---: | --- |
| +0xe4 | 0x5adfc70 | 20 B | 235 B | Both builders copy a 32-byte value from the returned pointer |
| +0x171 | 0x43ccd70 | 20 B | 71 B | ABCI and archive admission call the same cache initializer |
| +0x184 | 0x5b222f0 | 469 B | 555 B | Both related block owners share four cleanup calls |

## Rust projection and controls

[project.py](project.py) applies the existing local writer construction
to private build sources. [typed.rs](typed.rs) uses the same
`EthereumTxEnvelope<TxEip4844>` as the [admission reader](../../../src/node115-db/archive-block/checked.rs).
The 888-byte block contains a Header, a synchronized OnceCell of B256 and
the typed BlockBody. Layout assertions cover number at +544, cache at
+768, transaction vector at +816 and 336-byte elements. The key calls
`tx_hash()` on each signed envelope. The slow path uses
`get_or_init(|| header.hash_slow())`. Archive, height and place writers
remain in the same crate. The parent's serialization conversion remains
opaque, so this is an inspection harness with no runtime claim.

[batch.rs](batch.rs) models receipt-vector release as a separate call.
Its transparent owner drops the vector once and delegates Serialize.
[retain.rs](retain.rs) takes a second concrete reference to the tree's
owning iterator destructor. These affect inlining. The original source
type and exact compiler boundary are unknown. The ordinary system
transaction vector remains unchanged.

| Complete 32-unit build | References accepted | Compiled block cleanup |
| --- | ---: | ---: |
| Previous writer | 8/11 | 469 B |
| Signed types only | 10/11 | 616 B |
| Signed types and iterator | 10/11 | 696 B |
| Signed types and receipt batch | 10/11 | 479 B |
| Signed types, iterator and receipt batch | 11/11 | 555 B |

[controls.json](controls.json) keeps all three failed cleanup comparisons.
Each case has the same masked caller. [records.json](records.json) is
the last row alone. [compiler.json](compiler.json) records the caller,
each direct referent and the additional descendants inspected below.
[collect.py](collect.py) runs the existing `refs.windows` search and
`verify.check`. No fields from the controls or another caller enter the
result.

The main build uses Rust 1.95.0, LLVM 22.1.2, optimization level 3,
overflow checks, ThinLTO, 32 final codegen units and the parent's
16-unit Chrono. The archive supplies 372 matching `app.*rcgu.o` members.
[extract.py](extract.py) walks their x86-64 ET_REL sections and records
the actual symbol, offset, RELA type and addend. Rust LLD links those
objects separately with retained relocations, no relaxation and
`route` as a root. The resulting diagnostic shared object can have
unresolved external symbols. [links.json](links.json) checks each
direct call, GOT cell or PLT stub against the linked bytes. Two local
definitions have the same cleanup name. In the recorded link the
section symbol at 0x3a060 plus addend 683900 plus 4 places the call at
0xe0fe0. Substituting 0xcef40 fails.

## Predicting displacements

[proposals.json](proposals.json) records the existing compiler search
with every one of the parent seven windows withheld together. The
baseline supplies only FDE sizes, starts and field offsets. The FDE
lookup receives 0xcc and then zero for all 115 four-byte operands. The
displacement reader sees 0xcc for all 4,901 measured bytes in both
passes. The candidate lists are identical. [place.py](place.py)
independently enumerates every same-length FDE with the same fixed
bytes, or the corresponding GOT or PLT entries for indirect references.

* Seven operands have a single candidate. The +0x5a daily writer has
  37 compatible FDEs, 33 after the compiler search. The parent's
  typed 477 → 578 → 355 byte line path and the caller at 0x51fc3e0
  identify 0x4e39e40 even among all 37.
* The [transaction builders](../RE-009-i3910-tx-hash/) call at
  0x5602e7d and 0x5606ed5. Each then loads [rax] and [rax+16] into two
  XMM registers. Their destination selects one of four code matches.
* The [ABCI user](../RE-001-node115-once-header-fnonce/) at 0x4305850
  calls at +0x87. Admission at 0x41d5d90 calls at +0x301. They agree
  on one of seven code matches.
* Calls at 0x5828a30 +0x489 and +0x538 reach a 620-byte release.
  Its calls at +0x65, +0x12c, +0x14b and +0x156 agree with the other
  owner at 0x51c4ee0. Only one of the two 555-byte candidates has that
  same tuple at +0x43, +0x10a, +0x129 and +0x134.

Every supporting instruction is decoded from a disjoint FDE. These
shared-user tests are empirical attribution rules. They do not prove
unique linker order or identify the original Rust sources.
[comparison.json](comparison.json) keeps the two-pass result, witnesses
and all shape candidates. All eleven fields start at zero with addend
−4. Writing only `destination - (field_address + 4)` produces 406/406
equal bytes. Initially 366 bytes agree, including four zero bytes
inside the 44-byte field mask. All 362 fixed bytes agree. The replay
rejects the other 42 proposed destinations, four additional FDEs, every
single-byte low-bit flip, eleven shifted fields and eleven wrong targets.

## Limits one level deeper

[evidence.py](evidence.py) and [children.json](children.json) distinguish
direct body matches from the following additional checks.

* The 20-byte jump table at 0x93c73c resolves all five offsets to the
  compiled arms. All five 73-byte initialization routines agree outside
  their own relocation fields.
* The 40-byte descriptor at 0x6487df8 agrees, including zero drop, size
  24 and alignment 8. The two RELATIVE slots select 62- and 65-byte
  methods calling through 0x64df880. The corresponding compiler methods
  have lengths 177 and 180. The 692-byte once_cell routine at 0x5baafe0
  agrees only with the additional x86-64 TLSGD relaxation mask [30,46).
  This mask is never applied to the forwarder or its direct referents.
* Among 20 cleanup references, six resolve to the import or allocator,
  five have matching fixed bytes and nine differ. For example, the
  modeled batch release is 192 bytes against a 520-byte target, and
  the system vector helper is 189 against 431. The 555-byte outer match
  does not establish identity of these helpers or runtime drop behavior.

## Reproduction

From the repository root, with the captured file available locally,
Python 3.12.14, Capstone 5.0.7, pyelftools 0.33 and NumPy 2.4.4 were
used for [offline.log](offline.log). This step requires no compiler.

```sh
p=research/work-items/RE-009-i3910-forward-followup
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256" "$p/source-inputs.sha256"
python3 -B "$p/check.py"
```

For a build use Linux x86-64 with the parent archive-cross prerequisites,
Rust 1.95.0, Cargo offline sources, GNU binutils and the Rust sysroot
available to Python. Choose a fresh work directory.

```sh
w=work/forward-followup-replay
CONTROLS=1 nice -n 18 bash "$p/rebuild.sh" "$w"
python3 -B "$p/collect.py" "$w" --controls --portable
```

[build.log.gz](build.log.gz) records the selected build on an existing
Boat worker with one CPU. The two archive-cross support targets were
reused read-only via `ARCHIVE_DEPS`. The archive-pair-drop Cargo graph
was built fresh with its lock. [controls-build.log](controls-build.log)
reused those Cargo dependencies via `PAIR_DEPS` pointing to the release
deps directory. This reproduced the same linked file SHA-256 and built
the three controls. The default script builds both sets of dependencies.
[extraction.log](extraction.log) verifies the selected capture exactly.

[alternate.log](alternate.log) used an existing archive-pair-drop
dependency build in a different location. [strict-variation.log](strict-variation.log)
preserves the first strict comparison failure between builds. Their
crate disambiguators, object hashes, link placement and linked file
hashes differ. [alternate-extraction.log](alternate-extraction.log)
records the cross-build comparison. The optional `--portable` mode
allows Rust and LLVM name hashes and object provenance to change.
It checks each new LLD link internally and compares its edge kinds,
symbol names, dynamic types and copy counts across builds. All extracted
ET_REL code bytes, fields and candidate sets must agree. Omit
`--portable` for exact capture comparison. Logs replace local path
prefixes and strip trailing whitespace.
