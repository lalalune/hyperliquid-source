# RE-001 · #3906 · Production monitor vtable comparison

Component `foundation`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Verified with sources at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
The two Rust modules and the supervision Cargo inputs are unchanged from
`979e2fa219541d989738686f494d3d5c00d0d557`.

## Later result

The poll `0x15d5b00` has since been matched in full (430 B, with unwind data) by
[RE-001-node115-foundation-production-periodic](../RE-001-node115-foundation-production-periodic/README.md).
The unequal poll sizes below apply only to this packet's single-unit build. The
comparison of the compiled vtables is not covered there.

## Bounded question

Can the independent production task generate the vtables that connect poll
`0x15d5b00` to its thread and its error handler? The
[foundation vtable survey](../RE-001-node115-foundation-vtable-closure/README.md)
left this poll outside its inventory. The
[production probe](../RE-001-node115-foundation-production/README.md)
checked a subset of poll edges, and the
[outer LSDA analysis](../RE-001-node115-foundation-periodic-monitor-outer-lsda/README.md)
preserves the earlier 469-byte counterexample. This trial checks a separate
build of the three complete table sections, their two pointer fields each,
and the registered destinations of every outgoing call in the 430-byte FDE.

## Observations

All addresses are ELF virtual addresses. Each 32-byte Rust input section
has two `R_X86_64_64` slots with addend zero, at offsets 0 and 24.
Each target table in `.data.rel.ro` has exactly two `R_X86_64_RELATIVE`
slots at those offsets. Both sets of pointer words are zero on disk.
The two words in between store the size and alignment.

| Table | Size, align | Drop addend | Method addend | Rust section comparison |
| --- | --- | --- | --- | --- |
| `0x64012e8` | 160, 8 | `0x15e04b0` | `0x15d5b00` | 32/32 raw |
| `0x6400510` | 40, 8 | `0x15bc390` | `0x15b91d0` | 32/32 raw |
| `0x64005f0` | 8, 8 | `0x15be1a0` | `0x5ca5610` | 32/32 raw, existing std error table |

The file bytes agree for 96/96 bytes, of which 48 are relocation
placeholders. The replay checks the six addends separately. The first
two tables were outside the data registry at the cited revision. The error
table already has a comparison as `node115-lib-vtable-64005f0`.

* The wrapper loads the task table at `0x15d6272` before the handoff
  at `0x15d6287` and at `0x15d62e0` before cleanup at `0x15d62ea`.
  Its method slot at `0x6401300` selects the poll.
* The poll calls `0x15b7a80` at `0x15d5b51`. The thread table load at
  `0x15b7d51` selects the closure whose invocation calls through
  `0x64e11a0` at `0x15b91fd`. The addend `0x155fae0` leads to calls
  of `0x5cbbc90` and `0x15643a0`, the
  [disk monitor](../RE-001-node115-foundation-disk/README.md).
* Disassembly spans `0x15d5b00..0x15d5cae` exactly. The 7 direct and
  10 GOT calls reach 12 distinct local FDE starts and the two imports
  `pthread_detach` and `_Unwind_Resume`. The latter goes via
  `0x63f0a50` and the jump slot `0x64ee178`. Four RIP-relative data
  loads select the two Locations, the error table and the 22 bytes
  `failed to spawn thread`. The diagnostic descriptors indicate
  `base/src/production.rs:125:61` and the std thread spawn site at 131:29.

## Comparison and limits

The [Rust driver](probe.rs) boxes the actual `production::periodic` with
a zero-sized check function and Tokio 1.53.1 sleep. The task and thread
drop code reproduce 111/135 and 72/90 raw bytes respectively. Their
11 four-byte ET_REL PLT32 and GOTPCREL fields account for the entire
difference, with 181/181 bytes equal outside the fields. The recorded
operands include both branches of the task's timer-owner release and both
thread packet-release paths. The code does not establish the concrete
generic types of all their helpers.

The same single-codegen-unit build inlines additional work. The poll,
invocation shim and error drop give 2,564 vs 430, 286 vs 349 and 175 vs
209 bytes respectively. The Debug method remains external. Unequal
extents receive no byte comparison. A separate exploratory staticlib build
with eight units, ThinLTO and an additional wait-poll reference produced
472 bytes for the poll, still unequal. No successful poll reconstruction
or vtable referent equivalence follows from the equal table bytes.

[records.json](records.json) retains the compiler sections, symbol names,
source and target hashes, raw differences, call bytes and checks against
23 existing registered bodies. These include the twelve local targets,
selected callers, table methods and drop helpers. Five first-party bodies
cover 3,839 bytes (one raw, four qualified after relocation checks). The
18 dependency bodies cover 7,780 bytes (13 raw, five qualified). These
are rechecks of existing evidence, including the already registered timer
at `0x15d5cb0`. No new registration or gate is requested. The remaining
full-component denominator, LSDA and transitive call/data closure are open.
The next question is which production build context shares the spawn and
detach cleanup pad at poll offset `0x19c`.

## Reproduce

From the repository root, with Rust 1.95.0, its Linux GNU x86-64 target,
the offline crates for the supervision lockfile, Capstone 5.0.7 and
pyelftools 0.33, run the following. The [log](offline.log) records an
Apple Silicon host and two identical object builds. No captured or
compiled node code ran. Only local compiler and analysis files were written.

```sh
P=research/work-items/RE-001-i3906-pair23-B-monitor-vtables
D=$(mktemp -d "$PWD/work/monitor-vtables.XXXXXX")
bash "$P/build.sh" "$D"
python3 -B "$P/replay.py" "$D"
python3 -B "$P/replay.py"
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

The first replay re-extracts the object sections. The second uses the
stored excerpts. Both reject 26 mutations including redirected slots,
extra relocations, reversed methods, changed layout words and modified
drop instructions. The build script passes both host macro and Linux
dependency directories. The first attempt omitted the host directory and
failed with Rust E0463 for `tokio_macros`. New work is MIT. Dependency
licenses remain unchanged.
