# RE-002: node #115 deterministic Linux build plan

- Component ID: `foundation` (bounded build-provenance question, not component ownership).
- Target release and full SHA-256: node #115, Linux x86-64, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `a8616af9432b8d8517b2af677880e117b7c28ef3`
  (workspace base; the working tree used for this analysis was verified against the
  live `main` at this sha). No reference-source code is used or copied.
- Claim status: observation for the fields marked `exact`; inference for the
  fields marked `inferred`; unresolved for the fields marked `unresolved`.
- Scope included and excluded: included are the build inputs that the shipped
  node bytes record or bound. Excluded are runtime execution, any rebuild, the
  original build configuration, and every first-party code body.

`docs/TASKS.md` row RE-002 asks to "Document exact vs inferred compiler flags,
crate graph and fork versions; deterministic Linux build plan with unresolved
fields". The merged `RE-002-build-provenance` record answers the first part. The
plan is the part that is still missing: `docs/TOOLCHAINS.md` calls the matched
image "recorded requirements for a later matched build image" and warns that
matching the Rust release alone is not enough for byte identity.

This packet states that plan. It separates three things that are easy to mix:

1. build inputs the bytes prove (`exact`),
2. inputs that a stated reading of the bytes supports (`inferred`),
3. inputs no reading of the bytes can settle (`unresolved`).

It does not restate the existing provenance record. It re-derives the exact rows
from the artifact with its own reader and records agreement with the earlier
record where both describe the same bytes. It performs no rebuild, so it makes no
claim about byte identity. The independent compiler experiment below builds only its own fixture.

New analysis code and documentation use the repository's MIT terms. The captured
node retains its upstream rights. No source is copied or inferred from a rebuild.

## Reproduce

Run from the repository root:

```bash
python3 research/work-items/RE-002-node115-build-plan/verify.py
python3 research/work-items/RE-002-node115-build-plan/verify.py --control
```

- Tool: `python3 --version` = 3.12.3. No package outside the standard library is
  imported, and no external disassembler, linker or container runs.
- Input: `artifacts/node/115/hl-node`, SHA-256 above, 105,896,032 bytes.
- Working directory: the repository root. The script resolves the artifact from
  its own location, so any working directory inside the repository works.
- Platform: Linux x86-64. The script maps the file read-only and needs no write
  access to the artifact.
- Declared side effects: none. The script reads the file, prints one row per
  derived field, and exits 0 when every `exact` row matches. `--control` copies
  the file into memory, flips one byte of `.comment`, and must exit non-zero.
- Output hashes: the plan text is `build-plan.json` in this directory, already in
  the packet manifest. The artifact digest is printed by every run and checked
  against the digest in the plan.

Observed result at the recorded digest:

```text
plan matches the artifact
control: one byte of .comment flipped
control result: FAILED AS REQUIRED
```

## Evidence

Every row below is a file offset in the shipped artifact. The coordinate system
is the file, not a virtual address, because the sections used here are not
executable and carry no load address of their own.

| Observation | Section | First file offset | Count |
| --- | --- | ---: | ---: |
| `rustc version 1.95.0 (59807616e 2026-04-14)` | `.comment` | `0x64fce08` | 1 |
| `Linker: LLD 22.1.2 (/checkout/src/llvm-project/llvm 1cb4e3833c1919c2e6fb579a23ac0e2b22587b7e)` | `.comment` | `0x64fce34` | 1 |
| `GCC: (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` | `.comment` | `0x64fce93` | 1 |
| `clang version 22.1.0-rc2` | `.comment` | `0x64fcec0` | 1 |
| `/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860` | `.rodata` | `0x430444` | 110 |
| `/home/ubuntu/hl/code_Mainnet` | `.rodata` | `0x430405` | 863 |
| `z_vendor` | `.rodata` | `0x430422` | 4 or more |
| `z_forks` | `.rodata` | `0x4305e9` | 1 or more |
| `5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7` | `.rodata` | `0x95e058` | 1 |

Section coordinates used by the reader, with size and file offset:

| Section | File offset | Size | Address |
| --- | ---: | ---: | ---: |
| `.interp` | `0x2e0` | 28 | `0x2e0` |
| `.dynstr` | `0x3af0` | 12,533 | `0x3af0` |
| `.gcc_except_table` | `0x16c2c0` | 2,900,276 | `0x16c2c0` |
| `.rodata` | `0x430400` | 7,792,192 | `0x430400` |
| `.dynamic` | `0x64dd248` | 528 | `0x64df248` |
| `.comment` | `0x64fce08` | 209 | not loaded |
| `.eh_frame` | `0xca6ed8` | 7,803,772 | `0xca6ed8` |

The counts for `z_vendor` and `z_forks` are lower bounds in this table: the
reader stops after the first hits to stay bounded. The plan does not depend on
those counts, only on the strings being present.

Agreement with the earlier record. `RE-002-build-provenance/provenance-115.json`
was derived by another tool. For every byte fact this packet also derives, the two
records agree: the four `.comment` stamps at the same offsets, the rustc commit
path, the source root, the jemalloc version string, `DT_NEEDED`, `DT_FLAGS` and
`DT_FLAGS_1`, the `GLIBC`/`GLIBCXX`/`CXXABI`/`OPENSSL` maxima, the hardening
imports, the `.gcc_except_table` size, and the absence of `.symtab` and `.debug*`.
Two independent readings of the same file reaching the same numbers is the
useful part; this packet adds no second claim about them.

Boundaries validated: the ELF header, the section table and every section used
were read through the section headers, and every scan is limited to one section
by its own offset and size. The reader also requires the artifact digest and size
to equal the values in the plan, so a different artifact fails closed instead of
producing a plausible-looking table.

Limits of this analysis: it is complete for the rows it derives. It reads no
instruction, no unwind record and no symbol, so it cannot rank functions or
attribute them to a crate. Nothing here is timed out or range-limited.

## Implementation and comparison

Not yet implemented and not yet measured. There is no independent Rust path, no
`Cargo.lock`, no two-build comparison and no normalized comparison in this
packet, and none is implied. A rebuild is what would turn the plan into a matched
image, and `docs/TOOLCHAINS.md` already records why matching the Rust release
alone cannot achieve byte identity.

Corruption control: `verify.py --control` flips one byte inside the first
`.comment` stamp. The check must fail, and it reports the exact field it caught.
A checker that passes a corrupted input would prove nothing.

Fixture identity: the plan is bound to one digest. Rows are not transferable to
the visor capture or to any other release.

## Results and limitations

Machine-readable result: `build-plan.json` holds one row per field, and every row
marked `exact` carries the key that `verify.py` re-derives. The plan has 40 rows:
17 `exact`, 19 `inferred` and 4 `unresolved`.

What passed: all 17 exact rows match the artifact, at the digest in the plan, and
the corruption control is detected.

What remains unknown, and why the bytes cannot settle it:

| Field | What would resolve it |
| --- | --- |
| `RUSTFLAGS` | the original build configuration; it is not embedded. Pairs exclude only candidates: target-cpu, frame pointers, debug assertions, panic=abort and five LLVM inliner options are excluded (globally, final crate, instantiating crate); other options and knobs on generic-only crates are untested |
| vendored crate versions | vendor directory names that carry a version, or the original vendor plan |
| first-party crate versions | the original workspace; first-party paths carry no version |
| `Cargo.lock` | not embedded; only the original build record or a matched rebuild |

### What a checked increment establishes

The [frame-pointer control](../RE-002-node115-frame-pointer-control/README.md)
builds a standalone std-only Rust 1.95.0 `Error::cause` probe twice with
`force-frame-pointers=no` and twice with `yes`. The `no` outputs reproduce all
17 non-relocation bytes at target VA `0x14c5850..0x14c5865`, with one bounded
four-byte PC32 field. The `yes` outputs add an RBP prologue/epilogue and are
26 bytes, outside the authenticated 21-byte target FDE. This moves
`profile.frame_pointers` to inferred `no`. It constrains the matched
compilation, but does not observe original invocations or exclude per-crate
overrides elsewhere.

The [CPU-feature census](../RE-002-i11391-cpu-feature-census/README.md)
decodes every FDE extent and finds no instruction beyond SSE2 outside
runtime-dispatched kernels: 33 Rust extents (const-hex, httparse, memchr,
rand_chacha, revm-precompile blake2, sha2, compiler-builtins fma) all reach a
CPU-feature detector, and the 37 native extents are blst and zstd dispatch
variants. The image has no POPCNT. A zmij build that changes only
`-C target-cpu` reproduces two #115 FDEs at `x86-64` and at no v2/v3/v4 level.
This moves `target.cpu_features` to inferred x86-64 baseline.

The [optimisation and overflow matrix](../RE-001-i11391-r6w12-opt-overflow-matrix/README.md)
builds the vendored zmij 1.0.23 at opt-level 0, 1, 2, 3, s and z, each with
overflow checks on and off, all else fixed. Only opt-level 3 with checks on
reproduces both #115 FDEs `0x5d0e880..0x5d0eadb` and `0x5d0eae0..0x5d0ed54`
under relocation masks; unchecked builds do not emit a matching body. This
moves `profile.opt_level` to inferred `3` and `profile.overflow_checks` to
inferred `true`. Both remain open for first-party crates and per-package
profile overrides, which the pair test does not observe.

The [LTO mode pair](../RE-002-i11391-lto-mode-pair/README.md) builds the
requests harness at 16 codegen units with only the LTO mode changed. Counting
linked functions, thin reproduces 229 of its 250 registered FDEs; `false` 7,
off 2 and fat 0. Across the whole image thin matches 29,005 FDEs against 21,697
for `false`. This moves `profile.lto` to inferred `thin`.

The [codegen-units sweep](../RE-002-i11391-codegen-units-sweep/README.md)
rebuilds the same harness with thin LTO at 1, 2, 4, 8, 16, 32, 64 and 256
units. One unit reproduces 5 records and 2,412 whole-image FDEs, two units 103
and 12,550, and 4 to 256 units 216 to 232 and 27,173 to 29,243. This excludes 1
for the code the harness models, but no single value from 4 up fits every
value-dependent FDE, so the sweep alone did not settle `profile.codegen_units`.

The [object order census](../RE-002-i11391-object-order/README.md) counts the code
objects of four first-party crates from the order of their functions. `base` has 16;
`l1`, `node` and `node-bin` have 16 or 17 at the strictest setting. This moves
`profile.codegen_units` to inferred `16` for these crates.

The [dependency unit order](../RE-002-i11391-dependency-unit-order/README.md) compares the
function order of eight dependencies with builds at 23 unit counts. All 147 tokio pairs and
all 89 chrono pairs stand in the order of the 16-unit build; no other count fits. A wildcard
override for dependencies is therefore excluded. The other six crates do not decide there,
because all those builds set the count.

The [unset codegen-units test](../RE-002-i11391-unset-codegen-units/README.md) leaves the setting
out. rustc then still aims at 16 units but joins small ones. All eight dependencies stand in that
order; with an explicit 16, five of them do not. `profile.codegen_units` is now inferred as not
set. Writing 16 changes where functions of small crates lie. The requests harness reproduces the
same 229 records either way, but the [second set](../RE-002-i11391-unset-second-set/README.md) loses
116 functions of #115 with an explicit 16, 87 of them in h2: `tracing` then has more units, and its
`__is_enabled` is inlined where #115 calls it.
The same test excludes `debug = 2` and confirms opt-level 3, overflow checks, unwinding and
no debug assertions for tokio and chrono. The new field `profile.debuginfo` records the first.

The [link layout test](../RE-002-i11391-link-layout/README.md) links the
harness with rust-lld under the inferred profile. With Cargo `strip =
"symbols"` it equals #115 in program headers, RELRO, dynamic tags and flags,
GNU-only hash, 20-byte build-id, section attributes and file tail. Only the
`.gcc_except_table`/`.rodata` order, input-driven alignments and the clang
`.comment` differ. GNU strip, llvm-strip and rust-objcopy after the link each
leave a mark that #115 lacks. This moves `strip.stage` to inferred linker strip.

The [link input-order test](../RE-002-i11391-link-input-order/README.md) explains
the remaining order difference. rust-lld emits `.gcc_except_table` and `.rodata` in
the order their first input sections appear. rustc passes the post-ThinLTO objects
sorted by name. In #115 the first LSDA belongs to the first Rust function
(`0x14193f0`). Relinking the harness with an exception-table-first object at the
front gives the #115 order, and 20 of 22 link properties then equal #115. No linker
option or script is implied. The codegen-units sweep now also records that #115 holds
tokio `raw::dealloc` in three shapes that one harness gives at different unit values.

The [package override pairs](../RE-002-i11391-package-override-pairs/README.md) show
that those shapes follow the profile of the crate that spawns the futures, not tokio's.
Overriding tokio's codegen-units (1, 4 or 16) or opt-level (2) leaves all 40
spawning-crate bodies byte-identical. The shapes also depend on that crate's content:
346/355 B appears only at 3-4 units with 20 future types, and 5 or 80 future types give
the 16-unit bodies at 4 units. So these shapes do not identify a unit count. The same
packet adds only `-C llvm-args=-inline-threshold=180`, the candidate from lane i11388.
The requests probe then reproduces 15 of 250 records against 229, and the dealloc
bodies match no #115 FDE. `profile.rustflags` records this as a constraint.

The [LLVM knob pairs](../RE-002-i11391-llvm-knob-pairs/README.md) widen that test.
They cover the five inliner and ThinLTO-import options that harness packets set:
`-inline-threshold`, `-import-instr-limit`, `-inline-cold-callsite-threshold`,
`-inlinehint-threshold` and `-inlinecold-threshold`. The packet builds 18 one-knob
variants twice, and five further census options globally. The restated defaults give code byte-identical to base, and
base reproduces 229 records. Every other variant reproduces fewer records (13 to
227) and fewer whole-image FDEs.

An explicit `-inline-threshold=250` loses 190 records, although 250 is the O3
value. Passing a knob to the final crate alone acts like the global flag, because
the ThinLTO import and backend run in that process.

Passed through a rustc wrapper to the crate that instantiates the serde code
alone, `-inline-threshold=225` leaves 50 records. Passed to one dependency that
only supplies generic code, it changes at most 4 FDEs, so per-crate knobs on such
crates stay open.

This adds `profile.llvm_inliner_options` as inferred LLVM defaults. The
thresholds in harness packets compensate for missing harness context.

The [native C/C++ flag pair study](../RE-002-i11391-native-cc-flag-pairs/README.md)
compiles 28 Suite A variants (RocksDB, Snappy, bzip2, secp256k1) and 17 Suite B
variants (tikv-jemalloc-sys) twice under Ubuntu 24.04 GCC 13.3.0 (90 builds,
byte-identical across two independent roots). Every non-default codegen or
hardening change loses #115 FDEs, settling `-O3`, `-ffunction-sections
-fdata-sections`, `-fPIC`, `-fomit-frame-pointer`, baseline `x86-64` (no
`-mpopcnt`/`-msse4.2`), `-fcf-protection=full`, `-fstack-protector-strong`,
`-D_FORTIFY_SOURCE=3` (distinguished from `=2` and `=0` in both RocksDB and
jemalloc), C++ `-fexceptions`, `-frtti`, `-DNDEBUG=1`, `-std=c++17` (RocksDB),
and `tikv-jemalloc-sys` `stats` + `profiling` + default
`background_threads_runtime_support` + initial-exec TLS + `_rjem_` prefix.
This settles `hardening.cxx_objects`, `allocator.crate`, adds `native.cc_flags`,
and removes `the C and C++ object flag set` from `reproduce.unresolved_inputs`.

The [clang stamp packet](../RE-001-i11391-r6w11-clang-stamp-origin/README.md)
shows that the `clang version 22.1.0-rc2` stamp comes with Rust 1.95.0's
precompiled compiler-builtins `popcountdi2.o`, whose `__popcountdi2` equals
`0x63f0960..0x63f09c2`. The `toolchain.stamps` row now notes this source.

The [RE-001 caller record](../RE-001-node115-loc-edge-1563f76/record.json)
already identifies the taken edge at node VA `0x1563e9b`, the source location
`base/src/u.rs:163:17`, and the relocated callee at `0x1681da0`. On the
fallthrough the caller increments the loaded 64-bit word and stores it back.
At the all-ones boundary the taken path passes the location to a helper that
loads the literal `attempt to add with overflow`. This establishes a checked
operation at the site. The original Rust expression and the flags used for
other compiler invocations remain unknown.

Reproduce the additional instruction and literal reads with LLVM objdump
from the repository root (link-time ELF virtual addresses):

```sh
target=artifacts/node/115/hl-node
llvm-objdump -d --start-address=0x1563e93 --stop-address=0x1563ea8 "$target"
llvm-objdump -d --start-address=0x1681da0 --stop-address=0x1681db9 "$target"
# .rodata starts at both VA and file offset 0x430400 on this target.
od -An -tc -j "$((0x46eadd))" -N28 "$target"
python3 research/work-items/RE-002-node115-build-plan/profile_control.py
```

The first read shows a comparison against `-1`, a jump to `0x1563f76`
on equality, and `incq %rdx` followed by a store on fallthrough. The helper's
RIP-relative load at `0x1681da7` addresses `0x46eadd` (next IP
`0x1681dae` plus signed displacement `-0x12132d1`), the start of the literal.

The control builds one library with checks enabled and links that exact library
into two executables. The root and library compile the same ordinary Rust
addition. Only the root's overflow setting changes. With rustc 1.95.0
(`59807616e`) on aarch64 macOS, both additions returned `u64::MAX` for
`u64::MAX - 1`. For `u64::MAX` the library panicked in both executables;
the root panicked with checks enabled and returned zero with checks disabled.
Thus even an observed first-party checked addition is consistent with both
root settings. This compiler-behavior control uses host-built fixture code.
It makes no assumption about crate boundaries in the captured node.

Requested progress gate: none. This packet does not cover the whole scope of any
component gate. It covers one task row's remaining deliverable, and a gate stays
false until its own entire scope is covered with an evidence path.

A known limit: the `.comment` stamps identify the compiler and linker, but the
plan cannot say whether the toolchain was invoked through Cargo or through a
script, so the complete flag set stays partly untested. The plan therefore
states what a matched image must set, not that any image has matched.

Next question: for one bounded function that this release's provenance record
already binds, does a rebuild at the plan's settings reproduce its bytes, and
which of the four unresolved inputs changes the result first?

### Extended rustc `-C` codegen flags, LLD `--icf=safe`, and integrated `hl-node` link layout

The [extended codegen pairs](../RE-002-i11391-extended-codegen-pairs/README.md) test
four untested rustc `-C` codegen flags and independently confirm four additional LLVM
optimizer knobs across two identical 11-variant build sets of the requests probe:
`-C code-model=small` is byte-identical to base while `medium` loses 178/229 records,
21,371 FDEs and emits 2,134 non-small-relocation functions (inferring `profile.code_model = small`);
`-C no-vectorize-slp` loses 37/229 records and 504 FDEs (0 gained) and
`-C no-vectorize-loops` loses 8 FDEs (0 gained, inferring default loop/SLP vectorization);
`-C symbol-mangling-version=v0` reproduces the same 229/250 records and 28,993 vs 28,990
whole-image FDEs, so the set of functions does not tell the two apart. Their order does: the
[compiler flag pairs](../RE-002-i11391-rustflags-pairs/README.md) misplace 1 of 395 function pairs with
legacy names and 114 with `v0`, which infers `profile.symbol_mangling_version = legacy`. The same
pairs speak against `--cfg tokio_unstable`, `link-dead-code`, `no-redzone` and `force-unwind-tables=no`.

The [ICF-safe and section-alignment packet](../RE-002-i11391-icf-safe-and-align-provenance/README.md)
(extending [RE-002-node115-i11391-b](../RE-002-node115-i11391-b/README.md)) shows that
default `rustc 1.95.0` and Ubuntu `GCC 13.3.0` emit zero `.llvm_addrsig` sections, so
`rust-lld 22.1.2 --icf=safe` without `-addrsig` is byte-identical to `--icf=none`; enabling
`-C llvm-args=-addrsig` causes `--icf=safe` to collapse direct-call-only duplicates, which
is excluded by `#115`'s preserved non-address-taken Rust duplicate FDE families (`link.icf`).
Together with [RE-002-node115-i11391-a](../RE-002-node115-i11391-a/README.md) (startup arrays)
and [RE-002-i11391-hl-node-link-layout](../RE-002-i11391-hl-node-link-layout/README.md)
(integrated `hl-node` matching 19/22 `link_compare` fields, 12/12 TLS-aware segments,
7/7 `DT_NEEDED`, `.gcc_except_table`-before-`.rodata`, `.shstrtab` and 4/4 `.comment` stamps),
the remaining alignment differences (`.text` 256, `.rodata` 128, `.bss` 64) are traced to
input-section alignments (`sha3-asm` `.align 256`, `#[repr(align(128))]`, jemalloc `CACHELINE=64`).
