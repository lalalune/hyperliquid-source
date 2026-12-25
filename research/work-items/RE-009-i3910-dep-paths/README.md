# RE-009 #3910 · Five Storage dependency strings

**256 of 256 bytes agree directly** across five previously uncovered
`.rodata` leaves. Eleven RIP-relative instructions in seven registered
Storage dependency FDEs reach nine parent records. All five sections
match without masks. No code, first-party data, parent object, dynamic
relocation or milestone credit is requested.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Leaf VA | Compiler object | Logical bytes | Section bytes | Parent VAs |
|---|---|---:|---:|---|
| 0x439c57 | base64 0.20.0 encode.rs | 65 | 66 | 0x6437778, 0x6437790, 0x64377a8 |
| 0x43f20f | Rayon 1.10.0 slice/mod.rs | 60 | 61 | 0x646f030 |
| 0x44431b | shlex 1.3.0 bytes.rs | 62 | 63 | 0x64c2998, 0x64c29b0, 0x64c29c8 |
| 0x45010d | libstd buffered write error | 33 | 33 | 0x63f3c20 |
| 0x5eae72 | libstd buffered write error | 33 | 33 | 0x642d4a8 |

The three source paths each occupy a complete ALLOC, MERGE, STRINGS
input section with one trailing NUL. Each Location excludes the NUL in
its length word. The Rust error uses a separate 33-byte ALLOC section
without a terminator. The following bytes differ between the two
copies. Both reuse the same offset in the [223-byte compiler
payload](compiled.bin).

## Source and placement

[map.py](map.py) obtains the vendor directory from three other
Locations, at 0x6403070, 0x642ccd0 and 0x64440b0. Their paths name the
base64 fast portable engine and two Rayon iterator modules. They agree
on a common root, a versioned base64 directory and an unversioned Rayon
directory. For shlex, the source tree and package manifest supply the
bare and versioned names. Only the latter produces the independently
observed 62-byte length. There is no second shlex source path to
confirm that choice. The [mapping](map.json) is conditional on those
two candidate spellings.

[build.sh](build.sh) compiles the vendored sources twice with opposite
package spellings. The [Rust driver](probe.rs) keeps encode, quote and
the split of a parallel slice live. The script also extracts the one
ET_REL member of the installed Rust 1.95.0 Linux libstd rlib, SHA-256
`2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95`.
The [sysroot data census](../RE-002-node115-sysroot-data-sections/)
identifies the 24-byte SimpleMessage parent section ending in .367.
[capture.py](capture.py) follows its ABS64 relocation to section .366
and reads that section in full. It follows the seven compiler Location
edges the same way. All have a zero initial pointer and zero addend.
The [unlinked export](compiler.json) records the real object digests,
section names, lengths, file offsets and bytes. No node ELF is needed
for extraction.

[check.py](check.py) uses the complete FDE extents and disassembles from
each function entry to verify all eleven LEAs. It reads the nine
24-byte objects and the corresponding ELF64 R_X86_64_RELATIVE entries
directly. It never uses the [parent packet's](../RE-009-i3910-dep-relro/)
path-search predictions. The five leaf ranges are replaced together
with 0x55 and then 0xcc. Both runs return the same bindings before
reading the leaf contents. [Records](records.json) include every
instruction and complete RELA entry. **The parent pointers remain
visible.** This checks the identity and extent of their referents.
It does not predict the RELATIVE addends independently of those
pointers.

Ten byte-identical copies of the Rust error occur in the node. The
Storage users at 0x141ae83 and 0x233797d select the two recorded
copies. The parent at 0x642d4a8 retains its earlier Foundation
classification. The current caller at 0x23378b0 is registered as a
Storage dependency. Existing records are unchanged.

## Checks and limits

Three offline builds on one low-priority CPU in an existing Linux
worker gave [identical exports and executable digests](rerun.log).
The [final build log](linux.log) retains the vendored rayon-core
static-mut warnings with the scratch path shortened. No generated
binary or captured node was run. The [source pins](SOURCE.sha256)
match both checkouts. The [capture](capture.log) and
[comparison](replay.log) also show the following controls.

* The three alternative spellings preserve every line and column but
  change lengths to 58, 67 and 56. All fail the parent and content checks.
* Swapping the two Rust copies preserves the payload and fails the
  observed RELATIVE bindings. A location search based on equality alone
  cannot select these copies.
* One low-bit change per byte and 15 shifted or truncated comparisons
  fail. The repository's `byte_progress.compare_data` confirms all 256
  bytes. The registry scan checks the seven FDEs, all nine parents,
  exact duplicates and conflicting ranges.

These checks cover five dependency inputs only. They do not establish
the original Cargo graph, source tree layout, behavior of the callers,
or whole-ELF equivalence. [Notices](NOTICES) retain upstream terms.

## Replay

From the repository root with the captured node, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33, replay the saved comparison.

```sh
p=research/work-items/RE-009-i3910-dep-paths
sha256sum -c "$p/SOURCE.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/map.py" | cmp - "$p/map.json"
python3 -B "$p/check.py"
```

On Linux x86-64 with Rust 1.95.0, GNU ar and the locked dependencies
available offline, reproduce both builds and the independent captures.
Use fresh scratch directories.

```sh
p=research/work-items/RE-009-i3910-dep-paths
bash "$p/build.sh" work/dep-paths-build
python3 -B "$p/capture.py" work/dep-paths-build work/dep-paths-export
cmp work/dep-paths-export/compiler.json "$p/compiler.json"
cmp work/dep-paths-export/compiled.bin "$p/compiled.bin"
python3 -B "$p/check.py" --emit work/dep-paths-results
cmp work/dep-paths-results/records.json "$p/records.json"
```

The last command group also writes a candidate additions document in
scratch. Its expected SHA-256 is
`2745d24b4a6cccac843a03a31d04e02fbf94959c5e29d66d22e003cca107d850`.
