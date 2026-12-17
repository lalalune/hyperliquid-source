# RE-001 #11363 / #3929: name and compare jemalloc's initialized TLS object

Component: foundation / native-libraries (dependency evidence only).
Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF link-time VAs; `.tdata` offsets are section-relative.
Base and fetched `origin/main` commits, configured source hashes, tool versions,
and compile flags are in [build.json](build.json). Relevant prior packets and
comparison tools have no changes between those two revisions.

## Bounded question and result

Can named relocations in already compared jemalloc functions identify the large
remaining initialized TLS object and independently compare its initializer?

**Yes: `_rjem_je_tsd_tls` occupies `.tdata[216:2848]`, at TP−4264. All 2,632 bytes
match freshly compiled jemalloc data exactly, with no masks or data relocations.**
This names **27 of 34 nonzero qwords**, containing **31 of 38 nonzero bytes** in
`.tdata`. The result includes zeros within that object, not just its sentinels.
It does not compare the first 216 `.tdata` bytes or any `.tbss` bytes.

The [earlier slot audit](../RE-002-i3929-release-lsda-tdata-audit/README.md)
described repeated `1` initializers as Rust `State::Uninit` flags. For the 24
words at offsets 648 through 1016, this packet establishes the more specific
owner: **jemalloc rtree cache invalid leaf keys**.

| `.tdata` offset | jemalloc field | Initial value | Field width |
| --- | --- | --- | --- |
| 368 | `arena_decay_ticker.tick` | 1000 | 4 |
| 372 | `arena_decay_ticker.nticks` | 1000 | 4 |
| 376 | `sec_shard` | 255 | 1 |
| 377 | `binshards.binshard[0]` | 255 | 1 |
| 648 + 16i, i=0..15 | `rtree_ctx.cache[i].leafkey` | 1 (`RTREE_LEAFKEY_INVALID`) | 8 |
| 904 + 16i, i=0..7 | `rtree_ctx.l2_cache[i].leafkey` | 1 (`RTREE_LEAFKEY_INVALID`) | 8 |
| 1032 | `state` | 6 (`tsd_state_uninitialized`) | 1 |

These are public jemalloc field names bound to the target by relocation operands
and full initializer equality; no private Rust type identity is inferred.
The qword at 368 comprises two fields, and the qword at 376 comprises two
nonzero bytes. Qword count is not variable count.

## Evidence and method

[measurements.json](measurements.json) retains all 29 named fields, raw bytes,
complete nonzero-word remainder, five TLS operand byte pairs, full comparison
metrics and normalization fields for four FDEs:

| Rebuilt symbol | Target complete FDE | Bytes | Named TLS fields |
| --- | --- | ---: | ---: |
| `_rjem_je_tsd_cleanup` | 0x63ef810..0x63ef8d7 | 199 | 1 |
| `_rjem_je_tsd_fetch_slow` | 0x63ef8e0..0x63efba2 | 706 | 2 |
| `_rjem_je_malloc_tsd_boot0` | 0x63efbb0..0x63efc27 | 119 | 1 |
| `_rjem_je_malloc_tsd_boot1` | 0x63efc30..0x63efcbc | 140 | 1 |

The retained [tsd.o](tsd.o) is freshly compiled licensed jemalloc `src/tsd.c`,
not target bytes. Each source function hashes identically to its record in the
[existing native TLS census](../RE-002-node115-native-libs-wave3-tls-census/README.md).
Replay checks actual FDE extents, target hashes, relocation inventories and the
existing exact register-preserving relaxation comparator. All five rebuilt
`R_X86_64_GOTTPOFF` relocations name `_rjem_je_tsd_tls` with addend −4; all target
relaxed immediate fields contain −4264. The −4 is a PC-relative relocation
addend, not an additional subtraction from the relaxed immediate.

The actual `PT_TLS` file/memory sizes are 2848/4480 with alignment 16. Thus
4480−4264=216 gives placement independently of a byte-pattern search.
The symbol is `STT_TLS`, size 2632, alignment 8, in its own `.tdata` section.
There are no relocations in that initializer section.

The authored [probe.c](probe.c) uses the same public headers' `TSD_INITIALIZER`
and `offsetof` expressions. Its compiled [probe.o](probe.o) independently emits
the same initializer and the layout values; neither object is executed.
Both objects were rebuilt twice, sequentially, and compared byte-for-byte.
Source hashes cover the configured jemalloc C/header inputs, including generated
configuration headers. The pinned crate/version is recorded in `build.json`;
jemalloc's redistribution license is retained in [COPYING.jemalloc](COPYING.jemalloc).

## Replay from repository root

```sh
p=research/work-items/RE-001-i11363-w16-jemalloc-tls-initializer
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

Default replay needs the target, committed packet objects, prior native census,
repository comparison/FDE tools and pyelftools. It does not need untracked builds,
a compiler invocation, network access, or captured-program execution.

For two compile-only rebuilds using the configured source directory recorded in
`build.json` (it must be available inside the assigned repository):

```sh
python3 -B "$p/replay.py" --rebuild-dir \
  work/worker16-fresh/build24/x86_64-unknown-linux-gnu/release/build/tikv-jemalloc-sys-465d27fc39bcae55/out/build
```

This checks all recorded configured-source hashes first. Exact compiler flags
are in `replay.py` and `build.json`; GCC is Ubuntu 13.3.0. No build downloads
occur. Reconstructing that configured source directory from a clean checkout is
outside this packet; object replay remains self-contained with the dependencies
listed above. Public-header reuse is not a new independently authored allocator.

## Checks, limits, next question

[offline.log](offline.log) records the two-build and static replay results.
[checks.log](checks.log) records baseline `make doctor`, `make verify`,
`make reproduce`, and the existing std TLS map replay. Doctor reports optional
Ghidra unavailable; no Ghidra analysis is required here. All six corruption
controls reject: changing an initialized byte, either boundary zero byte,
one inconsistent TLS operand, uniformly shifted placement, and out-of-bounds
placement. The initializer comparison rejects any changed byte, including zeros.

Seven nonzero qwords remain outside this packet's comparison: offsets
16, 64, 88, 144, 168, 192, 208. The existing std TLS map independently accounts
for the word at 64 within DTORS; its replay passed here. The other six still need
named object/operand evidence. They are not assigned names from initializer
patterns. Next trace the first-216-byte TLS operands to named rebuilt objects.

This closes a 2,632-byte TLS data comparison, not issue #11363 or #3929.
The four code comparisons are pre-existing credit, not new code coverage.
Non-TLS call/data relocations remain normalized under the prior comparator;
this packet resolves only their five TLS operands. No `.tbss`, whole-ELF,
final-link, runtime behavior or acceptance-gate claim is made. The coordinator
retains full-suite/catalogue integration responsibility; no shared files change.
