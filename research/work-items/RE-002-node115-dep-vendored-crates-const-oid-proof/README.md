# RE-002 #3929 · const-oid Debug callers on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `84def82733afe92191af3414a7ad7e3c440596e8`. All addresses are ELF VAs.
Can the two callers that materialize the Display shim at 0x167b550
be distinguished from unrelated formatter twins?

## Observations

| Existing ID | Previous catalogue | New object raw | After relocation | Incoming relative relocation |
| --- | ---: | ---: | ---: | --- |
| node115-fde-twin-16a1b60 | 49/61 | 49/61 | 61/61 | 0x6409038 |
| node115-upper-twin-5c15220 | 53/61 | 50/61 | 61/61 | 0x64c0c38 |

These are upgrade candidates for the coordinator, with no new denominator.
The previous foundation twin carried a lowercase formatter label and
the storage twin reused 0x1692bf0. Their source comparisons differ from
this probe. The new comparison uses no masks. Both PC-relative FDE
records agree with work/index/node-115-fde.tsv. Each body loads a pointer
through rdi, prepares a stack argument and formatter callback, calls
through the GOT and returns in one straight-line sequence. Each incoming
slot follows three words (0, 8, 8), consistent with a reference vtable.

The verifier appends the independent adapter to a temporary extraction
of the MIT OR Apache-2.0 release, leaving upstream methods unchanged.
It applies S + A - P to the object's fields with addend -4. Neither
caller's instruction operands supply destination values.

* At +22 the PC32 symbol selects the reference Display shim from
  [const-codecs-link](../RE-002-node115-const-codecs-link/README.md).
  Its nine bytes also reproduce with GOTPCREL to the unique relative
  slot 0x64e1e58 for ObjectIdentifier Display at 0x167b740.
* At +41 the PC32 symbol selects a unique encoded `ObjectIdentifier({})`
  template at 0x44d668 by its bytes in the object.
* At +52 the GOTPCREL symbol names core::fmt::write. The
  [std census](../RE-002-node115-std-census/census.json) supplies
  0x1680500 and the ELF supplies its unique slot 0x64df6f0.

## Provenance and limits

The build-provenance and vendor-inventory records agree with two
z_vendor paths in .rodata and no version suffix. No corresponding
named fork appears in the inventory. The const-codecs-link probe lock
pins 0.9.6, archive SHA-256
`c2459377285ad874054d797f3ccebf984978aa39129f6eafde5cdc8315b612f8`,
upstream VCS `4432bcc0b2b721865740517e609e166e01726ccc`.
This identifies a compatible Debug implementation. The production
version, local edits, feature graph, actual caller types and runtime
reachability remain open. A separate rlib experiment with an external
Debug adapter produced a nine-byte forwarding jump. Same-crate
compilation permits inlining here without proving original LTO settings.

The verifier rechecks the prior linked Display and try_next bodies against
the ELF. Unlike the earlier const-oid-display comparison using catalogue
objects, this fresh rustc build with overflow checks yields **25 differing
positions** in the 427-byte Display overlap even after skipping the union
of both sets of four-byte relocation fields. Investigate code generation
around offset 145 before attributing this to source changes. The checked
657-byte try_next object matches the prior unlinked hash and links exactly
using that packet's field destinations, which are inherited evidence.
Unchecked builds differ in both size and instructions. No independent
resolution of deeper panic data, whole-crate identity or gate change.

## Evidence

Test results and runtime logs are static offline only. See [offline.log](offline.log)
for tool versions, rustc commands, hashes, six shifted destination controls
and eight corrupted caller inputs. No captured code or probe runs.
From the repository root with the pinned archive cached and work/ present:

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-const-oid-proof
make doctor
make verify
make reproduce
python3 -B "$p/verify.py" >work/oid.replay
cmp "$p/offline.log" work/oid.replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
