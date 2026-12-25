# RE-009 #3910 · Five file names reached through Storage descriptors

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference checkout was `ff4f64cdc1ce52546e824625647824f2a264e3a4`
with the staged Storage integration, joins and dependency data packets.
All addresses are ELF virtual addresses.

**Five complete read-only elements match 187 of 187 bytes without a mask.**
Six registered first-party Storage functions load six descriptors with nine
RIP-relative LEAs. Their relative pointer slots refer to these five elements.
The two launch locations share one element. Only the 20-byte restore name
belongs to first-party Storage. This comparison adds no code bytes.

| Start | Compiler input | Rust length | Stored bytes | Descriptors in the six callers | Attribution |
| --- | --- | ---: | ---: | --- | --- |
| `0x4326c1` | Blocking task source | 14 | 15 | `0x6443d58`, `0x6443d70` | Foundation |
| `0x433a33` | ruint quantity formatting source | 64 | 65 | `0x64879d0` | Foundation, vendored |
| `0x4358c8` | revm-bytecode slice source | 71 | 72 | `0x646ec98` | Storage, vendored |
| `0x43caab` | File publication source | 14 | 15 | `0x63fc108` | Foundation |
| `0x7d2284` | Restore height file name | 20 | 20 | `0x648b880` | Storage |

Attribution follows the referring descriptors and the modules that supplied
them. Across the image, 84, 3, 9, 7 and 1 RELATIVE slots respectively point
to these addresses. That count includes slots outside this analysis. The
[records](records.json) give the six caller IDs, full FDE digests, raw
instructions, descriptor bytes and addends checked here.

## Source and boundaries

* [build.sh](build.sh) uses the two original locked Cargo graphs. A
  compile-only [Rust library](probe.rs) retains the boxed future from
  [joins](../RE-009-i3910-joins-reference/probe/base/src/lu.rs), the
  production [marker](../../../src/node115-base/src/fu.rs), serialization
  of a U256 by serde_json, the original bytecode slice and a public static
  referring to [COPY_HEIGHT_FILE](../../../src/node115-db/src/db_home/restore.rs).
  The two base modules use ordinary Rust module paths. The vendor prefix
  comes from the earlier [shlex and base64 build](../RE-009-i3910-dep-relro/build.sh).
  Package names and paths come from the checkpoint hash manifest.
  [Input hashes](inputs.sha256) and [licenses](NOTICES) accompany the build.
* [extract.py](extract.py) reads only compiler objects. For each file name
  it follows a PC32 reference from the appropriate Rust function to a
  24-byte Location, then its R_X86_64_64 field into `.rodata.str1.1`.
  This is a merged string pool with one-byte elements. Each start is a
  string boundary and the first NUL occurs exactly at the Rust length.
  All four terminators are included. The checkpoint identifier occupies
  its entire 20-byte input section. Its 16-byte Rust string descriptor
  has length 20 and a single absolute relocation. The neighboring
  `TAR_COMPLETE` section is a placement check only.
* [compiler.json](compiler.json) records both object hashes, symbol and
  field provenance, logical lengths, pool offsets, raw descriptors,
  element bytes and pool hashes. [compiled.bin](compiled.bin) contains
  the five distinct elements in address order. The compiler received
  no captured ELF, caller displacements or placement addresses.
* The join module already preserves observed source positions. Boxing
  retains both the spawn and resume paths. Its locations at 116:5 and
  111:16 match the two target descriptors. The vendored source at 48:10
  and 342:25 also produces the expected coordinates. The marker's current
  `Location::caller()` is at **15:27**, whereas the target descriptor
  has **256:23**. The path and length match. No line padding was added
  to that source. No descriptor is being registered again.

## Conditional placement and replay

[layout.py](layout.py) receives seven checked neighbors, element sizes,
the length of an intervening file name and the extent of the marker.
It has no access to the five target elements or the six consumer records.
The packing assumptions came from prior inspection of this image.

* The launch name ends at `0x4326d0`. The quantity name follows the
  registered five-byte element at `0x433a2e`. The original bytecode
  source fills the gap from the end of the element at `0x43588b` to
  `0x435910`.
* The object at `0x43ca47` ends at another file name. Its 84 pointing
  records agree on a 37-byte length, followed by a NUL. The publication
  source comes next. The intervening name receives no registration.
* The height name follows the object at `0x7d2256`. Its end must also
  agree with the start of the 12-byte marker before `0x7d22a4`.

[verify.py](verify.py) then uses the [integration reader](../RE-009-i3910-storage-integration/edges.py)
to verify the six complete registered Storage functions, totaling 5,877
raw-equal bytes. It disassembles each from its FDE start, resolves all
nine selected LEAs, checks the six existing data records and tests the
layout predictions against the dynamic addends and target contents.
The full registry is checked for conflicting intervals. The proposed
five rows pass the repository data comparator in isolation.

The replay rejects 235 controls, including every single-byte corruption,
one-byte shifts in both directions, truncated elements, exchanged
equal-length base paths, changed instruction fields, pointer kinds,
addends, lengths and damaged placement inputs. A separate source build
retains the two vendor version suffixes. Only those two names change,
to 72 and 79 stored bytes, and both fail the target comparison.

## Source and build replay after integration

Only [the restore pin](prior-pins.tsv) changed among the
[15 inputs](inputs.sha256). The original checkout supplies the prior
file and `86493149fb170fc178b3f1a73e99608c458b777a` supplies the new
file. The new `run_evm_checkpoint_restore` wrapper leaves
`COPY_HEIGHT_FILE` unchanged. Restoring that one pin recovers the
prior input list with SHA-256
`69b17471cb49a9112a13ee9e0ea604e261ac1ddae55bb16549eb51cb209ab47f`.

The [release transcript](current-release.log) includes two clean builds
and a third that restored only the earlier `restore.rs` in the same
isolated workspace. Both ET_REL hashes and the [full compiler capture](current-compiler.json)
agree across all three runs. A [fourth build](default-compiler.json)
used the current source and Cargo's default cache on the same host.

The longer private cache path added 21 bytes to each of two Tokio file
names outside the measured elements. The transcript checks both string
pools element by element. Using the default cache exactly reproduces
the historical pools, offsets and relocation addends. The full object
hashes still differ. In the captured entries only the hashes in Rust
symbol names and anonymous section labels differ. The separate name
comparison omits those suffixes and leaves every offset in place.

All seven primary values and seven controls, logical lengths, descriptor
bytes and referring field offsets agree without masking. Applying the
existing comparison to each new capture reproduces `compiled.bin` and
all of `records.json` except its independently checked compiler digest.
Both replays still reject 235 corruptions. The publication position
difference remains.

## Reproduction

Use Python 3.12, Capstone 5.0.7 and pyelftools 0.33 from the checkout root.

```sh
set -eu
p=research/work-items/RE-009-i3910-fp-paths
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/verify.py"
```

For a fresh Linux x86-64 comparison, use rustc and Cargo 1.95.0, an
offline cache for the joins lock, the checked-in vendored checkpoint
dependencies and a checkout path without spaces. Each output name must
be new. The optional additions file is a proposal for registry review.

```sh
bash "$p/build.sh" work/path-check-a
bash "$p/build.sh" work/path-check-b
cmp work/path-check-a/compiler.json work/path-check-b/compiler.json
python3 -B "$p/verify.py" --additions work/path-check-a/additions.json
```

[offline.log](offline.log) retains both build summaries, compiler warnings
by crate, matching hashes, replay results and the isolated comparator.
Absolute paths in unrelated compiler pool entries can change object
hashes on a different host. A fresh extraction compares the selected
primary and control elements to the saved capture.

The common vendor root and base layout are supplied build assumptions.
These results do not determine the original checkout, complete dependency
versions, file contents, behavior at runtime or whole-Storage identity.
No generated probe or captured binary was run.
