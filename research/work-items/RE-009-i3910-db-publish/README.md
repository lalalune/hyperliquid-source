# RE-009 #3910 · Which shared helpers publish checkpoint files?

Five complete Linux x86-64 node #115 functions reproduce **2,836 of 2,836
bytes** after resolving 94 compiler relocations. The emitting component is
`foundation`. These are dependencies of the Storage restore path.

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`. All addresses are
ELF virtual addresses, with exclusive ends. This was static analysis on
Boat 11 plus offline runs of a Rust fixture. Only the reconstructed probe
performed filesystem operations. The captured executable, shell plans
and network services were never run.

## Rebuild and comparison

| Inferred function | #115 extent | Bytes | Raw equal before placement | Relocations | Equal outside fields | Equal after placement |
|---|---|---:|---:|---:|---:|---:|
| write_bytes_to_file | `0x15024a0..0x15026d1` | 561 | 487 | 19 | 485/485 | 561 |
| copy_dir_with_options | `0x15028f0..0x1502b78` | 648 | 562 | 22 | 560/560 | 648 |
| tmp_path | `0x1502f90..0x1503323` | 915 | 800 | 29 | 799/799 | 915 |
| touch | `0x1505a50..0x1505b69` | 281 | 249 | 8 | 249/249 | 281 |
| copy_file | `0x1505de0..0x1505f8f` | 431 | 369 | 16 | 367/367 | 431 |
| Total | 5 FDEs | 2,836 | 2,467 | 94 | 2,460/2,460 | 2,836 |

[records.json](records.json) contains the five complete symbol and section
identities, byte hashes, difference offsets, ELF relocation fields, per-field
resolutions, FDE addresses and exception records. [disassembly.tsv](disassembly.tsv)
pairs all 693 instructions with raw ET_REL and #115 bytes. Every covered
instruction decoded. Branches internal to a function reach instruction
boundaries. The FDE ranges, CIE, call frame programs, personality and
exception tables agree under [the unwind comparator](../../../tools/unwind_compare_115.py).
It resolves link-time pointers by referent and preserves the CFI padding.

Before placement the five bodies are all relocation-qualified. Only the 22
PC32, 15 PLT32 and 57 GOTPCREL four-byte fields from the compiler are masked.
Seven of those 376 bytes already agree. After placement all five are raw
equal, with zero normalized-only and zero unmatched bodies. The registration
uses [placed.bin](placed.bin) with no mask. [rebuilt.bin](rebuilt.bin) retains
the original code with zero addend bytes. No bytes from an adjacent helper
are added to the denominator.

## Evidence and interpretation

The [inventory](../RE-009-i3910-storage-inventory-owners/README.md) left
three of these helper owners undecided and treated the file copy as a Storage
lead. The `std` Location in the staging helper is from an inlined Once slow
path. Replaying the [owner audit](../RE-009-i3910-storage-owner-audit/README.md)
over the 3,042 FDEs from `0x14c2a40` through `0x15ed290` found 83 FDEs
citing first-party Locations, all in base, with zero undecoded bytes.
All five receive the same `base-segment` inference as their neighboring
file predicates. None has a first-party Location proving a source filename.
The names and Rust types below describe the recovered behavior.

- The restore body `0x44681e0` reaches the directory adapter through
  `0x64e0a18` at `0x4468379`, `0x44684dc` and `0x4468700`. After the
  source directory and destination parent checks, the flag selects
  `cp -al` or `cp -R`. The argument renderer at `0x15b0450` receives
  filtered words. The plan passed through `0x64e0a20` has tag 2 at
  offset 24. The move helper shares this runner and uses tag 0.
- The marker call at `0x446851e` reaches `0x1505a50` via `0x64e09e0`.
  An existing regular file returns success. Otherwise, after preparing
  the parent, the writer call at `0x1505b37` passes the empty byte span
  `(1, 0)`, the path and the forwarded Location. The height caller at
  `0x422f532` reaches the same slot `0x64e09e8`.
- The writer at `0x15024a0` draws a name, prefixes
  `fu_write_string_to_file_tmp/` and calls the staging helper at
  `0x150252e`. The write at `0x150255d` precedes the destination
  parent check. Failure reaches the formatter at `0x15026e0`. On
  success the move at `0x150264b` goes through `0x64e0a00`. See
  [checkpoint publication](../RE-009-node115-checkpoint-publication/README.md).
- Staging reads the config string at +24 after checking Once state at +80.
  It tries `{configured}/tmp/{name}`, then prefixes that entire path
  with `/tmp/` on parent failure. If both preparations fail it keeps the
  original name. The runner also uses this helper at `0x153604c`.
- The restore call at `0x446860a` reaches `0x1505de0` through `0x64e0a58`.
  It rejects missing sources and prepares the destination parent before
  passing the three doubles 1, 5 and 30 to `0x15612a0`. The
  [earlier copy_file comparison](../RE-009-i3910-copy-file/README.md)
  retained 27 differing stack displacements. The shared Rust parent
  fallback in [parent.rs](parent.rs) removes that discrepancy and also
  reproduces the register allocation where the destination stays live.

## Independent placement

[place.py](place.py) resolves function symbols using digest-checked
existing registry entries and the two new local destinations. It selects
unique symbol-zero `R_X86_64_RELATIVE` slots in the GOT, and resolves
`_Unwind_Resume` from the import and PLT stub. The existing move helper's
call at `0x1502e91` independently identifies the shared runner. The tilde
expander supplies the config, Once table and Location references. Checks
include the initializer, both callback pointers, file bytes, line 219
and column 20. For short literals the resolver checks the contiguous
`-R-alcpmvtmp` string and the adjacent retry array and label. Two other
path formatters select the same three-component template. The move
diagnostic identifies the empty format template. All literal contents
must match the compiler object.

[verify.py](verify.py) independently checks operand classes and widths,
calculates `destination + addend - field VA` and only then compares each
placed function. It also checks eleven selected caller edges by decoding
from their FDE entries. [controls.py](controls.py) repeats placement after
overwriting all five subject ranges with `0xcc` in an in-memory test copy.
It rejects 2,836 single-byte changes, one shifted offset and one changed
addend per relocation, swapped Once callbacks, a wrong Location, an
absent literal and a flag substitution.

## Reproduce

From the repository root on Linux x86-64, use Python 3.12 with Capstone
5.0.7, Rust 1.95.0 (LLVM 22.1.2) and the locked registry crates cached.
The build copies the [file utility probe](../RE-009-node115-file-utils/)
and [copy overlay](../RE-009-i3910-copy-file/overlay/) into a fresh
workspace under the supplied directory. This keeps the inherited Rust
2021 base library, Rust 2024 driver, overflow checks, ThinLTO, 256 codegen
units, jemalloc and pinned dependency overrides. It saves the post-LTO
objects and remaps the installed std path to the compiler commit for
the Once Location. New code is MIT.

```sh
p=research/work-items/RE-009-i3910-db-publish
out=$(mktemp -d work/db-publish.XXXXXXXX)
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
bash "$p/build.sh" "$out/first"
python3 -B -O "$p/verify.py" --objects "$out/first/release/deps"
bash "$p/build.sh" "$out/second"
python3 -B -O "$p/verify.py" --objects "$out/second/release/deps"
bash "$p/build.sh" "$out/variant" --control
python3 -B -O "$p/controls.py" --control-objects "$out/variant/release/deps"
```

The [offline log](offline.log) retains build summaries, warning headings,
fixture output, verification and negative results. Two independent output
directories produced identical complete post-LTO objects for the file and
marker functions. The build keeps the tracked marker in its own module to
retain Location forwarding and compiles [parent.rs](parent.rs) in both.
The alternative Rust form uses `unwrap_or` and constructs the command plan
directly. It passes the same [fixture](fixture.rs) while changing the five
extents to 582, 649, 904, 294 and 426 bytes respectively. No prefix
comparisons were counted. The fixture covers an existing regular file, empty marker,
binary payload, a blocked parent after staging, both copy flags, quoting,
NUL rejection and a nested file copy. It uses only a disposable tree.

## Limits

The file utility module also emits matching non-relocation code and unwind
records for the 115-byte parent error formatter, 132-byte write error
formatter and 482-byte move adapter. No extra credit is taken. The
marker module emits a specialized 108-byte copy of the parent error
formatter. Its call in the marker is placed at the registered 115-byte
helper, as in the file utility module. The separate 654-byte retry
helper matches outside relocation fields but differs in its unwind
program and exception table. These are remaining differences in the
probe as a whole.

[runner.rs](runner.rs) supplies a synthetic timestamp and sequence and
records command plans without executing them. The legacy fixture config
stands in for the global constructor. The recovered code layout does not
establish the user's actual configuration, process outcomes, durability,
crash consistency or a unique original Rust expression. The UTF-8 routine
shares the registered mutable-conversion address. Four calls in staging
through registers at `0x150321c`, `0x1503239`, `0x1503274` and `0x15032f7`
are consistent with dropping errors. Their runtime destinations are
unmeasured. No claim covers the complete restore caller, recursive callee
equivalence, the whole ELF or any component acceptance gate. The next
question is whether `0x1535fd0` itself reproduces the discard and capture
paths with the same cleanup tables.

The local `storage-db-publish.json` records the comparison at the time of the probe.
The shared registry already has these extents. The integration updates those
entries in place and retains the previous compiler comparison. The local
file is excluded from the registry to prevent duplicate credit.
