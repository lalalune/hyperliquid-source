# RE-009 #3910 · Account visitors, journal lines and contract values

Component `storage`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether references outside seven previously rebuilt Rust
functions predict the 119 fields their original comparisons left masked.
All addresses are linked ELF virtual addresses with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: The seven original objects agree in 5,205 of 5,643 bytes.
After resolving 25 PC32, 50 PLT32 and 44 GOTPCREL operands, all 5,643
bytes agree, including the 438 previously differing bytes. Seven placed
matches, zero initially raw-equal, zero residual masks, zero new windows.
[The comparison](comparison.json) records every instruction site and
linked operand, incoming call bytes, competing helper copies, per-body
hashes and offsets into [placed.bin](placed.bin).

| Rust body and input packet | Span | Raw | RELA | Placed | FDE VA | LSDA bytes |
| --- | --- | ---: | ---: | ---: | --- | ---: |
| [Sequence visitor](../RE-009-i3910-account-visitor/) | `0x2f92360..0x2f9251b` | 424 | 5 | 443 | `0xda95ac` | 0 |
| [Field visitor](../RE-009-i3910-account-visitor/) | `0x2f96fe0..0x2f970c6` | 226 | 1 | 230 | `0xda98b0` | 0 |
| [Contract JSON line](../RE-009-i3910-journal-frames/) | `0x38dc850..0x38dcc9d` | 1,006 | 26 | 1,101 | `0x121f160` | 88 |
| [Slot JSON line](../RE-009-i3910-journal-frames/) | `0x38dcca0..0x38dd124` | 1,039 | 32 | 1,156 | `0x121f1a4` | 40 |
| [Account JSON line](../RE-009-i3910-account-journal/) | `0x38dd130..0x38dd6ce` | 1,342 | 27 | 1,438 | `0x121f1f8` | 48 |
| [Contract encoder](../RE-009-i3910-contract-encoder/) | `0x3916360..0x3916519` | 397 | 12 | 441 | `0x1225840` | 52 |
| [Contract decoder](../RE-009-i3910-contract-decoder/) | `0x3916520..0x3916862` | 771 | 16 | 834 | `0x1225878` | 64 |

Test results: Three fresh Linux x86-64 builds of the five source packets on
`7f21f18d2f99514a8d8d5c84635931ecb883bada` reproduced the same [compiler
records](compiler.json) and each passed 12 Rust tests in the writer probes.
The assembly comparison covers the two reader probes too. The helper
descriptors come from the registry at
`b2b3c16216364e1ee9e94faa747090795201b5b4`. The static replay passed with
Python checks enabled and with `-O`. No captured executable ran.

Runtime logs: [First build](first.log), [second build](second.log), [fresh build on another Linux host](normal.log) and
[offline comparison](offline.log) include tools, function sizes, test
outcomes, hash checks and rejected mutations. Commands follow below.

## What constrains the addresses

[extract.py](extract.py) reads the ET_REL symbol tables, RELA records,
function extents, data sections, CIE/FDE records and LSDA sections without
a node input. It resolves full symbol names before removing path-dependent
ThinLTO promotion suffix numbers in the report. Source filenames are reduced
to package-relative suffixes. The hashes select the unchanged `bodies.bin`
slices in the five packets above.

[replay.py](replay.py) verifies the artifact, obtains checked FDE extents
and erases the seven spans from its code image. Reads overlapping them
also raise an error. It locates disjoint helper bodies using the [38
compiled templates](anchors.json), their SHA-256 values and their own
recorded masks. Some templates are previously linked compiler code.
Their identity is input evidence. No prior caller binding list is loaded.
The original target bytes are compared only after all seven predictions
are complete. Each field in `placed.bin` is the little-endian signed
value `destination − 4 − field VA` written over four compiler zeros.
Every symbolic occurrence must agree within its object function.

* Sixteen independent E8 checks trace the table readers, stores and
  rotating writers into these functions. Account reader `0x3262b90`
  calls the two visitors. The nine jump entries at `0x654650` follow
  from the field visitor's rustc addends and instruction boundaries.
  The other sequence decoder that calls `0x3d3cd00` selects the
  `serde_core` line 1096 column 17 descriptor and overflow GOT entry.
* The [compact MessagePack writer](../RE-001-node115-residual-evm-account/)
  supplies the three single-byte keys and two 16-byte constant addresses.
  Their halves reconstruct the sequence visitor's unique 32-byte literal.
  The key loads pair the three JSON entries with a U256 formatter, the
  u64 decimal routine `0x46ef580` and a fixed-byte encoder. Their common
  escaping and vector hex callees select the 20-byte and 32-byte key
  writers from two and three compiled copies. The same vector function
  also selects one of six `const_hex` copies, independently confirmed by
  two references in `0x41a0cb0`.
* Rustc emits distinct reserve symbols for body and newline. The defining
  frame and LF objects distinguish them. The JSON entry helpers and two
  [metric writers](../RE-001-node115-metric-frames/) select `0x43bd910`
  and `0x14cac50` respectively. The latter writers also check allocation,
  free, allocation failure and record handoff. GOT references require a
  unique RELATIVE slot in `.got`. `_Unwind_Resume` comes from its named
  JUMP_SLOT and the matching PLT stub.
* Fixed bytes, ABS64 offsets, nine method shapes and the target's dynamic
  pointers permit 10 formatting tables, 92 error tables and 56 static
  Bytes tables. The disjoint U256 entry at `0x465c560` selects the first
  two. Three 1,299-byte siblings share the Bytes range diagnostic and
  table layout. Two also use the selected numeric formatter. Both select
  `0x648c7d0` and `0x648c7f8`. The third, `0x4f01dc0`, uses a different
  formatter, table and Location.
* The contract decoder's custom error body has one matching FDE. Its
  ArcInner cleanup has four. Only `0x38fe850` shares both repeated
  panic references with a separately matched transaction-envelope
  cleanup. The disjoint `new_legacy` at `0x4325cd0` checks the default
  static, OnceLock initializer and analysis slot. The latter points to
  `0x5bde030` and four checked source Locations in `legacy/analysis.rs`.
  This call evidence leaves the [earlier legacy branch-order
  discrepancy](../RE-002-node115-tokio-revm-legacy-probe/) intact.
* Both CIEs match after placing the indirect Rust personality reference.
  The five compiler LSDA strings each occur once in `.gcc_except_table`.
  The unwind index supplies the FDE addresses and the distance to the
  next record. Three source FDEs have four trailing `DW_CFA_nop` bytes
  beyond that distance. Removing exactly those yields 444/444 linked
  FDE bytes and 292/292 LSDA bytes. Neither data nor unwind records add
  new coverage here.

## Reproduce

Run at repository root on Linux x86-64 with Python 3, pyelftools 0.33
and Capstone 5.0.7. The static check requires the authenticated ELF and
prior packet files. It needs no Rust build.

```sh
set -eu
p=research/work-items/RE-009-i3910-journal-placement
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
python3 -B "$p/replay.py" >work/journal-placement.log
cmp "$p/offline.log" work/journal-placement.log
python3 -O -B "$p/replay.py" >work/journal-placement.opt.log
cmp "$p/offline.log" work/journal-placement.opt.log
```

For a fresh build use cached locked dependencies, GNU binutils 2.42,
libclang and rustc 1.95.0. [build.sh](build.sh) reuses the five scripts
with one Cargo job. They build optimized ThinLTO probes with overflow
checks, including the original inline thresholds and control variants.
Each scratch prefix must be unused. The first independent run used the
same commands without a prefix. Only independently built unit tests run.

```sh
bash "$p/build.sh" first
bash "$p/build.sh" second
bash "$p/build.sh" normal
```

## Limits

The field assignments are tested inferences about this link. Equivalent
copies, symbol aliases and relative object placement complicate source
ownership. The selected debug formatter and LowerHex callback have
different extents in these probes (164 vs 421 and 431 vs 428 bytes).
Their destinations rely on disjoint evidence. The method masks and
source path differences remain explicit. The seven predictions establish
neither complete transitive callee identity nor a unique Cargo graph.
No broader storage identity gate is requested. Next resolve the two
branch tests in the direct legacy-analysis dependency.
