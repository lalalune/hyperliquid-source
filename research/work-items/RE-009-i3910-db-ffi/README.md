# RE-009 #3910 · Storage dependency operands

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository input was the integration tree based on 9eea34cf50.
This is a static comparison. No captured executable ran.

Can the 103 remaining compiler fields in this set of Storage dependency
windows be predicted without reading their 25 measured code bodies?

The [comparison](records.json) reproduces all 5,814 bytes across 1,518
instructions. It starts with 4,968 equal compiler bytes. The previous
registry candidates had 5,414 equal bytes. **The improvement is 400 raw
bytes in 24 existing windows.** The three-byte no-backtrace method at
`0x1696020` was already exact and stays unchanged. Six entries retain
the rust-core classification and 19 retain vendored-crates. These numbers
describe dependencies only. No first-party credit, component completion,
new code extent or whole-image equivalence follows.

| Group | FDEs | Open fields | Prior equal | Placed equal / extent |
| --- | ---: | ---: | ---: | ---: |
| RocksDB CString conversions | 4 | 8 | 1,124 | 1,156 / 1,156 |
| DBCommon write and destruction | 4 | 20 | 1,151 | 1,225 / 1,225 |
| anyhow construction and table methods | 3 | 2 | 101 | 109 / 109 |
| Tokio task guard and output | 2 | 11 | 437 | 484 / 484 |
| ReadOptions, iterator and get_pinned | 4 | 12 | 817 | 865 / 865 |
| Base64 stored input | 1 | 8 | 398 | 430 / 430 |
| rmp-serde error display | 1 | 14 | 398 | 454 / 454 |
| SystemTx sequence visitor | 1 | 17 | 584 | 649 / 649 |
| Previously unresolved FDE twins | 4 | 8 | 277 | 305 / 305 |
| Rayon zip dispatch | 1 | 3 | 127 | 137 / 137 |

## Inputs and comparison boundary

[inputs.json](inputs.json) lists the assigned ranges and points to the
prior and earliest public candidates. [export.py](export.py) reads
real STT_FUNC, RELA, CIE, FDE and exception records from Rust objects.
The two different 292-byte path functions are distinguished by their
prior **unlinked** compiler hashes. The others are selected by compiler
symbol, size or a definition reached from a compiler relocation. The
earlier Rayon input was linked. Its three reported fields are cleared
solely to confirm that the fresh unlinked compiler body agrees outside
them. None of those earlier linked values supply a destination.

[compiler.json](compiler.json) retains the raw compiler fields and
their symbols. Build comparisons ignore Rust crate disambiguators and
LLVM private hashes in symbol names. Function bytes, offsets, relocation
types, addends, selected constants, jump-table addends, frame programs
and landing tables stay in the comparison. The sole variable anonymous
ordinal at stored-input offset 349 changed from 392 to 393 on a clean
repeat. Before ignoring that ordinal the exporter checks the entire
32-byte FromUtf8Error vtable, including its size, alignment and two
absolute relocations to drop_in_place and Debug::fmt. The original
ordinal remains in the raw export.

The 430-byte stored-input encoder comes from the original
[archive-admission](../RE-009-node115-archive-admission/) probe.
[admission.sh](admission.sh) uses the real storage crates and copies
the manifest and lock into scratch. Its six Cargo path patches use the
same versions in the repository's vendor tree because the offline cache
lacked those six archives. The current node115-db manifest also brings
its own shlex 1.3.0. The vendored jobserver manifest omits its Windows getrandom dependency.
The script checks the resulting lock hash. The default 16 codegen units
produce a 12-byte forwarding stub. Building only node115-archive-block
with one codegen unit inlines the generic encoder and reproduces the
430-byte specialization, including all 15 compiler fields. This
is an object-only build. The native libraries are left unresolved and
the final linker is disabled. An isolated public encode wrapper had
produced a 12-byte forwarding stub or a 456-byte body. It still supplies
an independent 323-byte lookup object and matching 465-byte engine.

[predict.py](predict.py) starts with all 25 FDE ranges filled with cc.
Its code accessor rejects overlap. Disjoint helpers are identified by
full FDE and compiler body equality outside their own RELA fields. The
raw SHA-256, prior id and start of each independently recorded GOT
helper are in [peers.json](peers.json). The verifier checks these
disjoint bodies and the uniqueness of their slots. It resolves memcpy,
strlen and free from GLOB_DAT and _Unwind_Resume from JUMP_SLOT and
its PLT stub. [verify.py](verify.py) repeats prediction after zeroing the
same ranges and the new auxiliary records and removing the subjects
from the parsed FDE map. Both predictions, witness traces and deliberately
wrong alternatives must agree. It consults the older comparison files
only after that step to verify their compiler field shapes and baseline.
It never imports reported target displacements from those files.

The 219 text fields comprise 34 PC32, 51 PLT32, 133 GOTPCREL and one
GOTTPOFF. Each has addend −4. All 116 previously resolved fields are
recomputed. There are 4,935 bytes outside the 219 four-byte fields and
the three-byte TLS instruction rewrite. The sole rewrite converts the
initial-exec GOT load into a local-exec signed immediate in the same r15.
The final comparison against [placed.bin](placed.bin) has **zero masks**.

## How the remaining destinations were selected

* The C-string implementation slot comes from `0x5c94bb0+24`. The
  error format is the unique full literal emitted by [probe.rs](probe.rs).
  The write failure uses the message and Location recovered independently
  from `0x58287c0`, including db_options.rs line 3195, column 9.
* For the three DB owners, the unique BTreeMap::clear and nearest
  matching map drop establish the tree side. The nearest retained
  vector whose release sites both point to the matching options family
  supplies the normal and unwind OptionsMustOutliveDB releases. The
  anyhow constructor uses the nearest full compiler helper. The Debug
  table method agrees with the disjoint call at `0x1695cd0+8`.
* The point-task poll at `0x2b2be60` supplies the TLS offset, paired
  destructor and stage calls, and task-id slot. Range output uses the
  point sibling `0x2b16f30` for the shared readiness and panic data,
  the range cell destructor reached from `0x2b2d530` for its result
  drop, and `0x2b316b0` for stage replacement. [generic.rs](generic.rs)
  instantiates a blocking task with a 992-byte output element. The
  fixture constrains code generation and does not identify private
  capture or payload types.
* The two ReadOptions drops and one iterator drop require agreement
  across all other matching unmeasured copies and the ELF slots.
  get_pinned uses the nearest compatible ReadOptions drop and the
  remaining copy of the 152-byte panic data after accounting for
  `0x3d5e960`.
* The engine object used by `0x3d48180` and the unique matching
  465-byte encode_engine exclude one copy of paired base64 data. The
  remaining lookup object, three Locations, Invalid UTF8 message and
  matching vtable supply the fixed-engine references. Both vtable
  function slots must have the expected extents. The engine and UTF-8
  calls are shared.
* The nine rmp-serde jump-table entries are reconstructed from the
  local compiler PC32 addends. Their PC-relative values select a single
  table at the assigned function base. The eight format strings are
  unique, and the five formatter sites select the nearest compatible
  compiler helpers. Some short formatters have many interchangeable
  copies, all recorded in the witness lists.
* The 288-byte SystemTx wire sequence visitor uses `0x2689540` and
  `0x267f910` for the growth, tag, overflow and cleanup paths, and a
  full 133-byte compiler helper match for the u8 deserializer. The
  free, resume and panic-cleanup slots are checked on both paths.
  The Rayon callback's 715-byte helper has a single matching FDE.
  Its call_once site and the neighboring zip callback agree, as does
  the global registry slot.

Nearest-copy and two-copy exclusion are **layout hypotheses**. The
byte comparisons corroborate the resulting placements for this image.
They do not recover a historical link map, type graph or the internals
of every referenced routine.

## Four FDE twins and their labels

| Entry | Evidence from outside the measured function |
| --- | --- |
| `0x16f0f90` | Both error arms of `0x1705900` use one vtable whose method at +24 points here. The unsigned bound 0x7fffffff and sign extension check identify signed i32. The compiler emits i32, found inside the unique numeric name run. The old shlex twin at `0x14ca700` uses Nul. |
| `0x1c55fd0` | The landing call from `0x1c59cb0` pairs with the caller's normal release via `0x1697d00`. The original twin at `0x4c2b070` reaches another slow drop. |
| `0x2433df0` | `0x2473780` calls this guard and uses dying_next `0x24441a0` on both normal paths and Arc slow release `0x1697d00`. |
| `0x2434a80` | `0x247d690` pairs the guard with dying_next `0x2450f60` and the 56-byte semaphore release at `0x5ce88c0`. The old guard twin at `0x51be350` has a different iterator helper. |

The option and map fixtures demonstrate generic layout compatibility.
In particular, a semaphore in the option fixture does not establish
the type released at `0x1c55fd0`. These disjoint callers give better
role labels than the old twin symbols. They do not establish that every
caller belongs to Storage. The existing component and dependency
classifications remain unchanged for ownership review.

## Exception records and negative controls

The compiler and target agree in 23 complete unwind comparisons.
For 0x2a0e680, 0x1696120 the only
difference is four terminal DW_CFA_nop bytes. The comparison includes
CIE, personality, range, the CFA program, call-site spans, actions,
landing pads and available LSDA entries. These are separate from
coverage of function text. The [unwind stream](unwind.bin) contains
21 independently placed records, 629 bytes, covering only ranges
not already occupied at the time of the registry check.

[frames.py](frames.py) obtains each FDE address from the end of its
preceding disjoint FDE plus any intervening compiler record lengths.
The next disjoint FDE constrains terminal padding to zero or four bytes.
The CIE must match after resolving the Rust personality through the ELF.
The next disjoint LSDA anchors the new table by subtracting its compiler
length rounded to four. The sorted entry points determine the header
index. None of the shared CIE bytes or alignment gaps count as new data.

The original failed trial reached 5,791 of 5,814 bytes. The three outer
owner releases selected the wrong options helpers at offsets 94 and
237. A nearby OOM call selected the wrong slot at visitor offset 584.
The verifier reruns both failed hypotheses. It also checks every
single-byte mutation, shifted binding, invalid addend, misaligned field,
truncation and shifted extent. See [offline.log](offline.log) and the
per-function raw differences and witness instructions in [records.json](records.json).

## Reproduction

Use the repository root. Static replay needs the pinned ELF, Python
and Capstone 5.0.7. Full compiler replay additionally needs Linux
x86-64, Rust 1.95.0, gcc-13, libclang, GNU binutils, the repository
vendor trees and the referenced locked Cargo caches. Use a fresh
directory under ignored work for each build.

```sh
p=research/work-items/RE-009-i3910-db-ffi
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -BO "$p/verify.py"
out=$(mktemp -d "$PWD/work/db-ffi.XXXXXXXX")
bash "$p/build.sh" "$out/rebuild"
bash "$p/admission.sh" "$out/admission"
python3 -BO "$p/export.py" "$out/rebuild" "$out/admission"
```

The build reuses the archive-private-placement bindings-only RocksDB
graph, the rocksdb-crate-census main, storage-residual-rebuilds harness,
system-tx-visitor and alt-global-votes graph, and b-root-dispatch.
Cargo and rustc run offline with one Cargo job. Only compiler output
is examined. The reconstructed path does not establish target execution,
snapshot parity or a complete Storage implementation.
