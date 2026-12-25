# RE-009 #3910 · The two archive hash-index stores

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`. All addresses are ELF
VAs and ends are exclusive. Static analysis and synthetic tests only.

**Both functions remain open for byte matching.** All 630 synthetic cases agree
across the interpreted #115 stores, interpreted Rust object instructions with
shared callee contracts, and Rust tests. No new byte window or progress credit.

## Ownership and inputs

The [group constructor and forwarder](../RE-009-i3910-archive-forward/)
place three 248-byte tables side by side. The two calls below take 32-byte
hashes followed by a value pointer. The value is the height for the first
call and the height plus a zero-based transaction index for the second.
The [constructor study](../RE-009-node115-i3910-b/) follows both router
flags to the stores. The fresh routes skip tracking. Cases that enable
tracking, vary the kind, omit the value or substitute a prefix test branches
of the compiled functions beyond this particular caller.

| Index | Kind, prefix, group offset | Forward call | Store FDE range | Pending entry | Journal | Put | Submit |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Block hash | 22, `En`, +248 | 0x5b57909 | 0x57c49f0..0x57c5120 | 0x51ebd90 | 0x4e3c1e0 | 0x57c4e34 | 0x57c4fc2 |
| Transaction hash | 21, `Et`, +0 | 0x5b57973 | 0x57c5120..0x57c58cf | 0x51eb7f0 | 0x4e3ab60 | 0x57c5585 | 0x57c573d |

The two instantiations belong to Storage by caller, table and write path.
The shared slice concatenation, integer encoder and runtime remain dependencies.
[compare.py](compare.py) checks the caller instructions and complete FDEs,
resolves RIP slots through dynamic relocations, and records the register call
through the imported `memcmp` pointer. [records.json](records.json) contains
the raw target and Rust bodies, frame and exception records, call and data
references, and every compiler relocation. [disasm.txt](disasm.txt) decodes
both sides. Rust addresses are section offsets with unresolved displacements.

## Observed behavior

1. Both stores request the clock and create a write batch. A zero value pointer
   at row +32 takes 0x57c4a21 or 0x57c5151 directly to submit. No lookup,
   journal or put occurs. All 36 null cases still issued an empty write.
2. Dword +0 of the table must equal one to enter the pending tree. Occupied
   lookup compares 32-byte keys, with length at node +538 and child edges
   starting at +544. The selected progress cell is node +352 + 16 times
   the index. The tests reach both children of a height-one tree and insert
   into an absent root and either side of a one-key leaf. A miss seeks
   via 0x57c4870 and compares against a second prefix from 0x57c4710.
   The [scan rule](../RE-009-i3910-vacant-scan/rule.rs) supplies the Rust
   initial state.
3. The stores allocate eight bytes for the value reference. A dword tag of
   two saves increment zero. Other tags and a missing progress pointer save
   one. Calls to 0x5b3df10 construct `prefix || hash` and append an empty
   suffix. The signed first word at table +72 gates a timestamped
   [journal row](../RE-009-i3910-archive-lines/) before serialization.
   The observed arguments include the original hash and value pointer.
4. Kind +64 selects named MessagePack for 23 and 26 through 28. The selector
   uses 23 as a lower bound followed by mask `0x1c800000`. Both archive
   kinds use compact encoding. The scalar calls 0x57d00b0. The pair calls
   0x5b57740, which writes the height before the index. Named mode uses
   `blockNumber` and `index` at 0x93e70c and 0x93e2a0. For example the
   compact pair `(u64::MAX, 128)` gives `92cfffffffffffffffffcc80`.
5. Failing the first allocation or a later growth in the fallible serializer
   reaches 0x57e1970. All 48 injections still put a value of length zero
   with pointer one. A prior journal call is independent of this fallback.
   A zero-length put and a missing row therefore have different effects.
6. After put and temporary releases, a missing progress pointer or tag one
   submits. Tag two saturating-adds the saved zero and submits. For tag
   zero, mask `0x1fffe5` sets tag two and count one, mask `0x1fe00000`
   destroys without submit, and the remaining kinds set tag one and count
   one. This explains the 46 skipped submissions per function in the
   synthetic matrix. The normal kinds with tracking off submit.
7. Submit passes the pointer from table +56 advanced by 16 to 0x58287c0.
   That function loads the raw DB at +48, writes, destroys the batch and
   destroys the options. Empty and nonempty ASCII error strings from the C
   boundary exercise error conversion and release. These are separate
   batches. Persistence and crash recovery are outside this check.

## What the three comparisons establish

[probe.rs](probe.rs) models the accessed fields. The optional tuple, names
and signed writer word are inferred. It always constructs an owned map,
leaving the disabled native representation open. The raw DB bindings use
the repository's vendored header. The allocation shim is from
[the root-drop probe](../RE-009-node115-abci-root-node-drop/). The overflow
expression follows [the ABCI store study](../RE-009-i3923-abci-lthash-stores/).
The LLVM jump-threading threshold of four preserves a single put site for
success and error and reproduces the concat helper. This is a probe setting.

| Store | Native B / instructions | Rust B / instructions | Equal bytes at common offsets | First difference | Native / Rust instruction starts visited |
| --- | ---: | ---: | ---: | ---: | ---: |
| Height | 1,840 / 412 | 1,821 / 405 | 180 | +0x11 | 342 / 338 |
| Transaction | 1,967 / 443 | 1,915 / 434 | 220 | +0xd | 356 / 355 |

The unplaced store comparison uses no masks. Register choices, temporary
copies, branch layout and unwind cleanup differ. The height object has one
fewer `sdallocx` site. The identical transaction reference counts by role
do not establish placements. The two builds of the probe agree on both
store sections and their metadata. Two already registered dependencies
also match after placing only four-byte compiler fields at observed
destinations. The [pair serializer](../RE-009-i3910-archive-lookup-writer/)
has 242/274 equal raw bytes and 274/274 after six calls and two verified
literals. Concat has 378/406 equal raw bytes and 406/406 after nine fields,
including the compiler location pointing to `accum.rs` line 204 column 1.
All 17 individual redirects fail. No further helper matches are inferred.

[verify.py](verify.py) uses the repository's [static interpreter](../../../tools/x86_115.py)
for both complete caller objects and the 20 reached #115 helper functions.
The second run reads the original STT_FUNC bytes at a synthetic address
and resolves PLT32 and GOTPCREL contracts by compiler symbol. It changes
no instruction bytes. Both interpretations follow the same #115 lookup,
concat, serializers, vector growth and DB write helper. They share hooks for
clocks, journal output, allocators, libc, ASCII conversion and the RocksDB
C interface. Calls outside those contracts fail closed. The helper bodies
of the Rust static library are outside that behavioral comparison. Both
interpretations give equal allocation, growth and sized-free sequences.
The ordinary Rust tests in [harness.rs](harness.rs) instead use the Rust
map, key builder and encoders, a synthetic iterator and batch, a fixed
timestamp and a journal observer. A short output buffer supplies real
encoding errors in the tests. The interpreter injects allocation failures
in the fallible writer.

[traces.tsv](traces.tsv) gives one verified row per input. Columns are
store VA, kind, pending fixture, signed writer word, value present, height,
index, prefix hex, serializer fault, C error selector, events, put key hex,
put value hex and final progress. A dash means absent. An empty value
field means a zero-length put. Events are C create, Q seek, J journal,
A compact, M named, P put, W submit and D destroy. C errors 0, 1, 2 mean
success, empty and nonempty message. The scalar ignores the index column.
The fixtures exercise unsigned width boundaries, all 29 kinds, both
writer branches, absent and occupied entries, exact and suffix-only
iterator keys, and short writes. Each store has 315 cases including
101 seeks, 269 submissions and 46 destroys without submission.
Twenty-four mutations of branch conditions, widths, masks, a sized free,
calls and slots are rejected.

Untested paths include unwinding, real journal output, slow-scan sampling
and its configuration initializer, tree splits, general allocator failure
and actual DB I/O. The partial instruction counts are observations over
these inputs. No full-function byte equivalence or whole-node claim follows.

## Replay

On Linux x86-64 with Rust 1.95.0, libclang, Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and cached locked Cargo dependencies, run from the repository
root with a fresh directory one level below `work`. The build uses one
Cargo job. It compiles the static library twice and runs only the synthetic
test binary and offline checks. The captured node is read as data.

```sh
p=research/work-items/RE-009-i3910-open-pair
out=work/open-pair-replay
mkdir -p work
bash "$p/build.sh" "$out" >work/open-pair.log
cmp "$p/offline.log" work/open-pair.log
for f in disasm.txt records.json traces.tsv; do cmp "$p/$f" "$out/$f"; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the compiler and tools, object comparisons,
Rust tests, visited instruction counts, trace digests and negative controls.
