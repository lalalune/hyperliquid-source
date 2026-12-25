# RE-009 #3910 · Default compression and checkpoint lifetime

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis against the staged Storage tree based on
`c83149fdc66867cd76b717de15f6c4956e3ac1a0`. The only runtime test used a fresh
Rust executable, vendored RocksDB and synthetic data in a private directory.

## Source refresh

A second offline replay used the `kv.rs` in
`55e6c914e837e273f9368d5eaf731c1096efef20`. Its added read-only
`visit_evm_receipt` method changes one of the 49 input pins. The earlier
`kv.rs` digest was
`e8cc2f18dd93493fa517cb824873c1a5a72169ee24093da24d445546e219649b`.
The current digest is
`208ff9ec83c1ddf0f560d901620c2d7d9b98d8bad2826fd5f093876379fc2c95`.

The [rerun](refresh.log) rebuilt the Rust library and release objects in
separate fresh target directories on Linux with one build job. Both links
reused the same vendored RocksDB and Snappy archives by hash. The native
observer log, extracted compiler records and static comparison reproduced
byte for byte. This fixture exercises `open_all` and checkpoint operations.
It makes no behavioral claim about the new receipt visitor.

## Results

Exchange, Rpc and EvmState all select the default column family, Snappy and
uncompressed WALs on the measured default paths. The checkpoint implementation
borrows the database and deletes two allocations in order. A C error string
has a separate libc lifetime. I found no discrepancy in the maintained
[open](../../../src/node115-db/rocksdb-checkpoint/owned.rs) or
[checkpoint](../../../src/node115-db/rocksdb-checkpoint/lib.rs) calls for these cases.

| Existing Foundation code | Bytes | Previous raw equal | Rust bytes outside fields | Placed raw equal |
| --- | ---: | ---: | ---: | ---: |
| `0x1697060..0x16971ab` rocksdb 0.21.0 `Checkpoint::new` | 331 | 283 | 283 | 331 |
| `0x37bee70..0x37befc6` rust-core descriptor fold | 342 | 295 | 294 | 342 |
| Total | 673 | 578 | 577 | 673 |

Both placements use 12 four-byte ELF relocation fields. One byte in the
unplaced fold fields already matched. The improvement is 95 raw-equal bytes
and 96 fewer masked bytes. The code extents and owners stay unchanged.
[records.json](records.json) gives every field, emitted value, old differing
offsets and the checks on other bodies. [sites.tsv](sites.tsv) records 334
instruction sites from the static comparison. The checker decodes 56 full
FDE bodies including the two measured ones. The other bodies retain their
previous evidence and receive no new credit here.

## How the placements were selected

[build.sh](build.sh) compiles the existing [marker probe](../RE-009-i3910-marker-reference/)
without changing its source or Cargo graph, with Rust 1.95.0, ThinLTO and real
native archives. [compiler.py](compiler.py) reads the objects without any node
image. [place.py](place.py) obtains the starts from two outside callers and
the FDE positions from `.eh_frame_hdr`. It masks both measured functions,
their FDEs, the two shared CIEs and the fold LSDA with `cc` before resolving
code fields. The parser checks the digest and indexes the original ELF first.
Only the final comparison uses the original bytes of these intervals.
The computed code is in [placed.bin](placed.bin) and [fold.bin](fold.bin).

* `0x1698c15` calls the constructor. Two codegen units emit the same code,
  RELA bindings and unwind program. Ten GOTPCREL fields resolve through unique
  import slots or unique separately matched named functions and their GOT
  slots. The remaining PC32 fields use one complete 35-byte compiler literal
  unique in `.rodata`. Addends +12 and −4 select offsets 16 and zero at
  `0x47b42b`. This is the defensive null-handle case with no C error.
* `0x3d5edb7` calls the fold. The PLT32 symbol at offset 168 of the actual
  5,661-byte Rust caller selects its definition. The caller itself differs
  from the [family-link](../RE-009-i3910-family-link/) compiler input at
  +581 and +4914, both MOV versus LEA on separate error paths. Its 127
  relocation shapes agree. The fold bytes agree in both builds. Only the
  fold is proposed here. At zero input `0x37bee88` jumps directly to
  `0x37bef53`, writing the original zero length through the accumulator.
* The fold uses seven GOT fields, two PLT calls to `_Unwind_Resume`, two
  PC32 records and one direct cleanup. The Options failure sites in
  `0x4524660`, `0x57c6530` and `0x3d5ed10` agree on the literal and
  `Location`. The fresh object identifies `db_options.rs:3065:13`. Its build
  prefix differs. The [prior remapped location](../RE-009-i3910-family-link/location.json)
  supplies the full target path and length cross-check. Nine 161-byte cleanup
  copies agree outside fields. The ordinary and unwind exits at `0x45248dd`
  and `0x4524a6b` both use `0x4534ac0`. Selecting that EVM copy is a layout
  inference. All eight other assignments fail the raw comparison.
* Every displacement is computed as symbol or slot address plus addend
  minus field address. The off-window bindings and rules benefit from
  earlier observations of this layout. This is conditional reconstruction
  of the link at these addresses. No natural-link identity is claimed.

The 68-byte and 84-byte FDEs and the 41-byte fold LSDA already have registered
comparisons. The LSDA prediction assumes four-byte packing immediately before
the neighboring table at `0x2ca964`. [common.bin](common.bin) contains the
24-byte zR CIE and 32-byte zPLR CIE in address order. Both disjoint neighboring
FDEs independently give the CIE address in each case. The first also agrees
with the `.eh_frame_hdr` pointer to `0xca6ed8`. The second at `0x103d604`
uses an indirect PC-relative pointer at +19 to `0x64efa28`, the sole
relative slot for `rust_eh_personality` at `0x5cad7b0`. These are shared
Foundation records with 82,631 and 48,005 FDE users respectively. Of the
56 common bytes, 52 come directly from Rust objects and four are computed
at placement. They carry no exclusive Storage ownership.

## From default options to the compression selectors

[layout.cc](layout.cc) measures the vendored C++ ABI. The GCC 13.3.0 positive
and `-USNAPPY` negative builds of the 1,303-byte family constructor have
1,213 and 1,212 bytes equal to the node before linking. The unplaced comparison
separates 25 four-byte relocations and a single REX_GOTPCRELX MOV to LEA
relaxation at +551. The latter resolves to the independently registered table
at `0x64d37a8`. Removing Snappy changes exactly byte +70 outside those fields,
from 1 to 0. The full linked constructor is separately registered as raw equal.

1. Both selected Rust branches reach `rocksdb_open` at `0x5d33cb0`. The
   EvmState name is absent. The named-family call at `0x3d5f652` is a
   different branch. The other [descriptor evidence](../RE-009-i3910-descriptor-proof/)
   identifies the default and optional statistics strings.
2. `Options` is 0x590 bytes with DB options at +0 and family options at
   +0x290. The constructor at `0x60b3ff5` loads the low pair `01 ff` and
   stores it at family +0x220. This is Snappy and a disabled bottommost
   override. The per-level vector at +0x70 is empty. WAL compression at
   DB +0x217 is the last byte of the zero qword at +0x210. The shard setters
   write create-if-missing, a 128 MiB write buffer and the table factory.
3. The plain-open overload at `0x5e65530` copies the pair from +0x4b0 at
   `0x60b4b24` and then through the descriptor copy at `0x5d39240`.
   The initial vector is empty. The equal end and capacity pointers take
   `0x5e655f2 → 0x5e662c0`. This bypasses the inline store at `0x5e65a15`.
   The first insertion calls `0x5d37320`, allocates one 0x320-byte element
   and calls `0x5d36e00` with both pointers adjusted by +0x20. The word
   load and store at `0x5d371a4` and `0x5d371c2` put the pair at descriptor
   +0x240. DB +0x138 is zero, so the branch at `0x5e65ba1` skips the second
   descriptor. The stats helper at `0x606ead0` would instead set mode zero
   and a 2 MiB buffer.
4. The `ColumnFamilyData` constructor has initial and mutable options at
   +0x68 and +0x6c0. After the sanitizing copy, `0x5d958b5..0x5d958bc`
   passes the word from +0x288 to +0x813. The vector stays empty. Leveled
   flush selects mutable +0x153 at `0x5d51c5c`. With compression enabled,
   the bottommost sentinel and empty vector select the same byte at
   `0x5d99150`. Universal compaction, explicit disabling and per-level
   overrides have distinct branches. A selected codec alone does not imply
   that every block will be stored compressed.

## Ownership and runtime controls

The checkpoint factory at `0x61e05a0` allocates 16 bytes, stores a borrowed DB
pointer at +8 and installs the address point `0x64d7d30`. The C wrapper gets
a separate eight-byte allocation. The first vtable slot selects
`CreateCheckpoint` at `0x61e6b70` with flush threshold zero. The deleting
destructor is at vptr +24. It resolves to `0x61dfca0`, so the comparison at
`0x5d34387` skips the base-class shortcut. The virtual call deletes the
16-byte implementation, then `0x5d343bb` deletes the eight-byte handle.
Rust reaches the destructor on ordinary success, returned error and unwind.
Constructor failure bypasses handle destruction.

`SaveError` at `0x5d2e0e0` frees a previous error if present. These Rust
callers initialize the pointer to null. It formats the status and returns
a `strdup` allocation. Each ordinary error path makes an owned Rust string
and frees the original pointer through `0x64e20d8`. This differs from
deleting C++ status storage and from releasing the checkpoint handle.

[observe.cc](observe.cc) uses pass-through link wrappers and thread-local
pointer comparisons. [native.rs](native.rs) opens all three shards, checks the
persisted options through both text and native reload, flushes a synthetic
value and inspects the resulting table properties. The [log](native.log)
confirms Snappy for each shard and the 16 GiB / 32 KiB cache and block
profile for Exchange and Rpc versus 2 GiB / 16 KiB for EvmState.

A duplicate open fails on each lock. Interior NUL fails before the C checkpoint
call. A pre-existing destination fails in RocksDB, then the same handle succeeds
at a fresh path. The copy retains the before value after a live update. An
additional EvmState adapter test fails over a regular file, preserves that
file and the live DB, and releases the checkpoint before returning. The four
handle lifetimes and seven error-pointer frees appear in the log. The first
[rejected assertion](rejected-assertion.log) expected an empty per-level
assignment. The writer omits that key. The corrected test requires its absence
and checks that native `LoadLatestOptions` yields zero entries.

The static replay also rejects 16 semantic controls, listed in the records,
and a one-bit mutation at every measured code and unwind byte. The native
fixture does not force allocation failure, null success, non-UTF-8 C errors,
unwind or a concurrent close. Live database recovery, unrelated options and
callbacks, other native revisions and whole-ELF equivalence stay outside
these findings. No project gate changes.

## Replay

From the repository root with the pinned artifact, Python 3.12 and Capstone
5.0.7. [verify.log](verify.log) is the recorded output.

```bash
set -euo pipefail
p=research/work-items/RE-009-i3910-option-audit
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/PINNED.sha256"
python3 -B "$p/replay.py" | cmp "$p/verify.log" -
```

For a fresh offline Linux build use Rust 1.95.0, GCC 13.3, libclang and the
vendored RocksDB and jemalloc build prerequisites. The output path and its
ancestors must avoid the substring `checkpoint` to satisfy the directory guard.
Only `native.sh` runs the new synthetic fixture. The marker executable is
inspected through its compiler objects. [build.log](build.log) records
versions, input and native archive hashes from Boat. Archive hashes can
depend on build paths. The recorded release builds reused a private debug
target compiled from the same manifest and lock with one job, debug info off
and incremental compilation off. Omitting `NATIVE_DIR` builds it first.

```bash
set -euo pipefail
p=research/work-items/RE-009-i3910-option-audit
d=work/options-115
unset NATIVE_DIR
bash "$p/build.sh" "$d"
python3 -B "$p/compiler.py" "$d" >"$d/compiler.json"
cmp "$p/compiler.json" "$d/compiler.json"
bash "$p/native.sh" "$d"
```
