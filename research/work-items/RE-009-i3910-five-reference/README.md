# RE-009 #3910 · Three batch folds and two table deletes

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. These five first-party windows are
additional to the 97 in the [original comparison](../RE-009-i3910-storage-reference-check/).
No prior rows are assumed for them.

[The five records](records.json) pass the unchanged `verify.check`.
All 53 direct references compare equal under that test, with 14 code
and 39 symbol matches. This identity check and the five-window prediction
are distinct results. **The three typed scanner callers remain visible
for the prediction.** The joint assignment of scanners and folds with
both sets of edges hidden is still unresolved.

| Start | Role given the callers | Bytes | Raw equal | Outside RELA | Placed equal | References |
|---|---|---:|---:|---:|---:|---:|
| 0x3d4bb90 | Contract fold | 639 | 612 | 611/611 | 639 | 7/7 |
| 0x3d4be10 | Account fold | 639 | 612 | 611/611 | 639 | 7/7 |
| 0x3d4c090 | Slot fold | 639 | 612 | 611/611 | 639 | 7/7 |
| 0x3d4c310 | Account delete | 301 | 245 | 241/241 | 301 | 15/15 |
| 0x3d4c440 | Slot batch delete | 601 | 541 | 533/533 | 601 | 17/17 |
| **Total** | | **2,819** | **2,622** | **2,607/2,607** | **2,819** | **53/53** |

## What the compiler shows

The [fold link](../RE-009-i3910-visitor-reference/) resolves each scanner's
two actual calls to the same local 639-byte function. At +0x97 each fold
reaches a 769-byte Rayon extend. The [nine pairwise comparisons](matrix.json)
all pass because their compiler shapes agree. Under a one-to-one mapping
six permutations survive that test. The incoming scanner calls select
one of them. The linked extend's bridge loop independently increments
and decrements the row pointer and remaining span by 40, 96 and 88
bytes respectively. The combined probe's bridges measure 1,022, 1,038
and 1,022 bytes. The target's bridges measure 790. No equality claim
covers those bridges. The [fixed-exterior counterexample](../RE-009-i3910-fold-proof/)
still applies if the caller edges are withheld too.

[compose.py](compose.py) builds two more probes from existing MIT sources.

* The [account model](../RE-009-i3910-account-batch/) uses an inline
  RocksDB handle in the Arc payload. The three-CGU link also retains the
  write status caller. This gives the 301-byte account body, 347-byte
  address key, 406-byte concat, 365-byte write and 48-byte paired cleanup
  in one link. A boxed handle gave a 305-byte caller with the same write.
* The [slot model](../RE-009-i3923-abci-slot-batch/parts.rs) uses the
  [owned row error](../RE-009-i3910-slot-release/) with a 96-byte row.
  It maps the owning iterator to 56-byte keys. The two-CGU link retains
  both single-key deletion forms and the nonempty write caller, the key
  constructors and the reserve and concat controls. It omits the read
  function pointers from the retention list. Both the normal and cleanup
  calls at +0x1b4 and +0x23e lead to the same 288-byte iterator destructor.
  The write at +0x1d4 resolves to the 365-byte helper in this link too.
  The key, concat and paired cleanup also match. The account specialization
  of this build is only 282 bytes. It cannot stand in for the first probe.

[Failed profiles](controls.log) include the 302- and 256-byte iterator
variants. One boxed-handle build matches the 601-byte root and both
iterator calls but emits a 373-byte write. In the `select` section
the intermediate object sizes and truncated digests come from a
compile-only screen before final dependency imports. `witharray-240`
keeps the two erases and the address and code keys while omitting
slot, account, code and generic get readers. Only the final ThinLTO
links supply the recorded callee identities. Other attempts at a
single delete link are retained in `merge`. These observations describe the probe builds. The original settings remain unknown.

## Prediction and controls

[inputs.py](inputs.py) takes unplaced compiler templates and disjoint
anchors from the sibling packets. It reads no earlier scanner or fold
placements. [predict.py](predict.py) authenticates the whole ELF and
uses the [guarded reader](../RE-009-i3910-props-link/image.py) to erase
the five text spans through the following starts and the five FDE spans
through the following records. The start set is fixed. Each typed
scanner has one outside match, checked against its constructor.
Each typed [bridge and consumer](../RE-009-i3910-rayon-link/) has one
outside match. The bridge call distinguishes its extend among three
copies. The separate account and batch callers are at 0x3c27ce8 and
0x3c27ee9. DB reads at 0x3d48970 and 0x3d48700 bind the key helpers,
concat and paired release. The prefix scan binds the row error cleanup
in the unique iterator match. The write helper has one complete match.

Each field is an originally zero four-byte PLT32 or GOTPCREL with
addend −4. Imports and local slots come from dynamic relocations.
[The prediction](prediction.json) freezes all displacements and
[all 2,819 bytes](predicted.bin) before comparison. [capture.py](capture.py)
then checks the real object definitions, RELA, linked edges and original
`refs.windows` results. [links.json](links.json) includes root bytes,
addresses, symbol identities and callee hashes. Object and linked frame
comparisons return `equal` for all five roots.

[Static checks](offline.log) refuse 20 erased endpoint reads,
12 external mutations, 222 record corruptions and three incorrect
linked strides. [Repeated comparison](paired.log) found identical
records, linked evidence, matrix and predicted bytes after rebuilding
the two delete links. These results do not establish a single shared
node build, runtime vtable contents, complete helper closure, whole-ELF
layout or a component denominator. No registration or gate changes.

## Reproduction

Use the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, NumPy 2.3.5 and Capstone 5.0.7. The [build log](build.log) used
rustc and Cargo 1.95.0, LLVM 22.1.2 and the offline dependency build of
[visitor-reference](../RE-009-i3910-visitor-reference/). The source inputs
are pinned in [inputs.json](inputs.json). The linked and node images
are read statically. No probe or captured node runs.

```sh
p=research/work-items/RE-009-i3910-five-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
LIBCLANG_PATH=/usr/lib/llvm-18/lib bash "$p/replay.sh" work/five-fresh
```

For the same warm support invocation used on Boat, supply a second
directory that already contains the completed visitor-reference build.
This reuses only the supporting dependencies and the actual linked
scanner program with its objects. Both deletion links are built afresh.

```sh
bash "$p/replay.sh" work/five-recheck work/i3910-visitor-reference
```
