# RE-009 #3910 · Join failures and the archive point read

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses with exclusive ends. Static comparison only.
The build links the Rust probes. Neither the probes nor the node were executed.

## Result

The [reference audit](../RE-009-i3910-storage-reference-check/) accepted 38 of the 48
fields in these three existing Storage windows. A single Rust/ThinLTO executable
now yields 48 accepted fields using the same `verify.check`. The ten changed
classifications cover two diagnostic calls, three reader calls and five panic
locations. The other 38 fields retain their classifications. There are 23 code,
14 symbol, five location, four data and two table references.

| #115 range | Function | Raw object bytes equal | Equal outside RELA | Placed bytes equal | Fields before → after |
|---|---|---:|---:|---:|---:|
| `0x29b0880..0x29b0963` | Join error | 190/227 | 187/187 | 227/227 | 9 → 10 |
| `0x2a191e0..0x2a195a7` | Point-read future | 857/967 | 855/855 | 967/967 | 20 → 28 |
| `0x2c7f720..0x2c7f803` | Join error, second copy | 190/227 | 187/187 | 227/227 | 9 → 10 |

The two 227-byte windows use one Rust definition. Their placement differs.
This packet adds no registered bytes and changes no acceptance gate.

## Evidence and placement

* [records.json](records.json) holds the three complete records for the
  [unchanged checker](../RE-009-i3910-storage-reference-check/verify.py).
  [link.json](link.json) retains the unplaced objects, RELA kinds and addends,
  predicted bases, linked instruction bytes and destinations, unwind data,
  and selected descendant paths. [offline.log](offline.log) contains the actual
  compiler versions, dependency build, full comparison and replay.
* [check.py](check.py) discards the reference tool's overlaid `body` immediately.
  It recovers each unique unlinked Rust definition independently, checks all four-byte
  RELA fields, follows the actual PIE instructions and checks what they name.
  Both join wrappers have the same 32-byte normalized CIE, 40-byte CFA program
  and 33-byte parsed LSDA with five call sites as the linked Rust function.
  The point read has 32, 68 and 81 bytes respectively and 12 call sites.
  The comparison uses the repository unwind reader to normalize link-time
  pointers and separately checks personality and type identities.
* [place.py](place.py) reuses the disjoint witness method of
  [point-placement](../RE-009-i3910-point-placement/bindings.py). All three subject
  bodies are overwritten with `cc` and then `00` in independent in-memory copies.
  The two sets of 48 predictions must agree. Only code outside these windows,
  the independently compiled cleanup signature, data, FDE extents, imports,
  PLT and dynamic relocation mappings enter the predictions.
  Each compiler field receives `S + A - P` before the comparison with #115.
  The second switch reference uses addend 12. The other 47 use −4.
  The placed comparison has no remaining mask.
* The two other callers at `0x2a04070` and `0x2cb1eb0` distinguish the
  diagnostic copies at `0x2a02770` and `0x2cd4190`. Two disjoint cleanup
  callers distinguish `0x29e25b0` and `0x2c86ea0`. The registered reader task's
  vtable selects `0x2b3ddb0` independently of the point-read future. A
  992-byte copy, Pending tag 4, slot +24 call and memcpy import identify
  `0x2e4b3d0`. The two independent reader callers at `0x2a0acc0` and
  `0x2a225c0` select the first join wrapper for the future's +0x257 field.

## What the new link establishes

The [probe](probe/probe.rs) uses published Tokio 1.53.1, anyhow 1.0.86 and
tikv-jemallocator 0.6.0. Its async logic follows
[the reconstructed reader](../../../src/node115-db/archive-block/async_reader.rs).
The explicit cold diagnostic follows
[the join-error probe](../RE-009-node115-archive-join-error/probe.rs).
It takes the string-slice path for static text and formats dynamic arguments
to an owned string. Each 58-byte diagnostic reaches both the 110-byte owned
and 51-byte borrowed message functions. For the owned path, the 167-byte
constructor and its 159-byte error destructor also match outside their fields.

The point read now reaches a 747-byte blocking spawn, the 354-byte
`JoinHandle::poll` and the same 227-byte join wrapper in one executable.
The I/O error drop through spawn +0x296 also matches at 209 bytes.
The source paths, line breaks and opening brace columns are intentional.
They reproduce the independently observed locations `base/src/lu.rs`
111:16 and 116:5, and `db/src/block_reader.rs` 27:70.
They provide no evidence for the surrounding original source text.

There is one necessary difference between object and linked comparison.
The reference object's poll fingerprint masks the entire seven-byte
`R_X86_64_GOTTPOFF` instruction starting at +37. The fixed-width record
checker masks four bytes per entry, so the original object-only record
fails as `other`. The new build retains `.rela.text`. The linker rewrites
`4c 8b 2d` to `49 c7 c5`, also seen in #115. The checker verifies the
psABI relaxation with `Object.relaxed`, requires the object and PIE RELA
fields to agree, and computes the fingerprint from the actual PIE with
the immediate at +40 masked. All three opcode bytes participate. The
PIE and #115 TLS immediates differ. [task-link](../RE-009-i3910-task-link/)
addresses that placement separately. The original failed fingerprint is
preserved in `link.json`.

## Controls and limits

Seven codegen units, the extra retained error conversions, two poll sites
and retained drop pointers are harness choices found by compilation search.
Two additional linked builds keep the same reader outside its fields
but are rejected. [rejects.json](rejects.json) retains both callee bodies.

* With eight units and `--cfg private_io`, spawn +0x291 loads a value
  (`8b`) where #115 takes an address (`8d`). The I/O drop is 206 vs 209 bytes.
* With seven units and `--cfg short_poll`, the join poll is 343 vs 354 bytes.

The replay rejects 227 corruptions. It changes each field's destination,
predicted base and class, removes each field, damages all 23 code
fingerprints and checks four unwind mutations per function.

Direct reference agreement has finite depth. The borrowed message reaches
a 171-byte constructor where #115 has 169 bytes at `0x2a02480`.
The selected block layout gives a 214-byte poll-result destructor at both
drop sites where #115 has 904 bytes at `0x2ded1b0`. A separate
[archive poll drop](../RE-009-node115-archive-poll-drop/) probe reproduces
that larger destructor. Neither descendant is counted as equal here.
The 17-byte context type, opaque database, block contents and synchronous
read are layout or code-generation stand-ins. This does not establish a
working database reader, complete callback equivalence or whole-node identity.

## Replay

From the repository root with the #115 artifact and the reference checker's
Python dependencies installed, including NumPy and Capstone, run

```sh
p=research/work-items/RE-009-i3910-joins-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
```

For the full Linux x86-64 rebuild, use Rust 1.95.0 with the locked crates
already cached. The build directory must be fresh. The commands below
leave the evidence untouched.

```sh
mkdir -p work
out=$(mktemp -d work/joins-reference.XXXXXX)
bash "$p/build.sh" "$out"
OPENBLAS_NUM_THREADS=1 python3 -B "$p/check.py" --build "$out"
```

The build uses Cargo offline, one job, checked release arithmetic, ThinLTO,
one linker thread, saved object files and retained relocations. The log's
three executable hashes are in the order `link`, `private_io`, `short_poll`.
The replay checks the measured code, fields and link records. Absolute build
paths can change the whole probe file's hash.
