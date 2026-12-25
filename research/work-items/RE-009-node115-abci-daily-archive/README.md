# RE-009 · #3923 · Which daily EVM checkpoints go into the archive?

Component `abci`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
All addresses are ELF virtual addresses. The analysis covers both full
functions below. Only the first counts as first-party ABCI code.

The [Rust implementation](../../../src/node115-abci/src/engine/daily_archive.rs)
takes injected host operations. It returns the ordered decimal names of
members after tar succeeds, even when publication or marking fails. Both
warning exits return an empty vector. Missing status directory, listing,
scan, quoting and command errors exit before publication.

## Native observations and interpretation

* In the maintenance FDE at 0x4d98c40, the call at 0x4d98cab uses
  0x64e9540, an ELF RELATIVE slot pointing to 0x38c40f0. The owner uses
  a result pointer, a borrowed home and the day in EDX. The status
  directory and final output use the String at +24 in the 80-byte
  configuration payload behind 0x64e0918. The status path is
  `{cham_dir}/data/periodic_abci_state_statuses/{day}`. The formatter
  at 0x150ce90 matches the independent [Day](../../../src/node115-base/src/liner_date.rs)
  implementation. The template at 0x44db85 supplies the missing-directory
  message. The database home controls the scan and tar root separately.
* At 0x38c4205 the sorted path listing goes through 0x64e09d0 to
  0x15021d0. The owner builds a BTreeSet iterator, calls 0x15b54d0, then
  calls 0x4468e30 to [scan checkpoints](../RE-009-i3910-home-scan/README.md).
  The basename projection is inferred from the collector chain through
  0x153f7b0 and 0x155ca60. For an absent filename the API retains the
  original string. A successful directory listing supplies joined names.
* Each 32-byte row holds an owned directory and a height at +24.
  Zero and one row bypass sorting. Two through twenty use 0x4373cf0,
  larger inputs use 0x36f2560 through 0x64e9260. Both sort helpers match
  the stable ascending key implementation outside compiler relocation
  fields. The borrowed row collector at 0x3d71420 tests decimal height
  membership. The [height projection](../RE-009-node115-abci-archive-heights/README.md)
  at 0x37c0160 preserves duplicates. Numeric aliases such as `04` do not
  select height 4.
* The nonempty route reads the first and last selected heights and obtains
  a suffix at 0x38c43a7. The temporary name is
  `/tmp/evm_state_checkpoints_{first}_{last}_{suffix}.tar`. The destination
  is `{cham_dir}/data/daily_evm_checkpoints/{day}/{first}_{last}.tar`.
  A regular destination at 0x38c44b5 selects the warning exit.
* At 0x38c4985 the owner passes the 136-byte chain of six prefix
  arguments and projected member views to 0x3d71a60. The rebuilt
  `alloc::vec::SpecFromIterNested` collector has eight calls. Its two
  capacity checks name the Rust 1.95.0 sysroot locations in
  `spec_from_iter_nested.rs` line 57 and `vec/mod.rs` line 4015.
  Its growth edge calls 0x43bd910. At 0x38c49be the resulting views
  reach the [filtered shlex 1.3.0 join](../RE-012-node115-startup-join-15b0450/README.md).
  The error conversion is 0x14cca10. The runner call at 0x38c4a1a
  passes tag 2, consistent with `capture: None`.
* After command success, parent preparation at 0x38c4cbc precedes a
  second destination probe at 0x38c4cdf. If the final file now exists,
  0x38c4cfc attempts temporary removal. Otherwise a positive temporary
  probe leads to 0x38c4d55, which attempts a move. The three error drops
  call dynamic vtable slot zero. Their concrete targets remain open.
  All ordinary paths join at 0x38c4d68 and call 0x4468b70 once per
  selected row in order. The
  [marker helper](../RE-001-node115-foundation-tar-marker/README.md)
  uses the selected directory, preserving literal separators. The API
  tests inject failures on every branch and exercise a competing writer.

## A quoting difference that changes membership

The format program at 0x44ca79 produces the single word
`--exclude="**/TAR_COMPLETE"`. Both double quotes are literal. The
[offline fixture](words.rs) renders it with the pinned shlex crate and
the [existing renderer](../RE-009-node115-restore-directory-copy/files.rs).
Rust and Python tokenization preserve both quotes and a directory
containing a space and apostrophe. An embedded NUL produces a quote
error before the runner or markers.

The [synthetic membership test](membership.py) passes fixed arguments
directly to GNU tar 1.35 in a private temporary tree. The quoted word
includes `7/TAR_COMPLETE` in the archive. The unquoted pattern omits it.
That distinction limits the direct-argument interpretation in the
[earlier command study](../RE-009-node115-daily-archive-tar-command/README.md).
The test never evaluates a generated command. It establishes the fixture
result for this tar implementation. Actual host tools and runner behavior
on a live node remain outside this evidence.

## Full comparisons

| FDE range | Source | Instructions | Raw equal | Equal outside RELA | LSDA sites |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x38c40f0..0x38c51ee | [owner](probe.rs) | 850 | 3,867/4,350 | 3,842/3,842 | 34 |
| 0x3d71a60..0x3d71df8 | chained arguments, rust-alloc | 230 | 873/920 | 872/872 | 3 |

[Raw object bodies](bodies.bin) concatenate two whole STT_FUNC sections.
[Records](census.json) include raw difference offsets, symbols, inputs,
all operands and destinations, data bytes, helper metrics and both frames.
Only four-byte PC32, PLT32 and GOTPCREL fields are excluded, respectively
46/19/62 in the owner and 4/2/6 in the collector. All 139 match decoded
external operands. Each independently rebound displacement reproduces
the captured bytes. Neither stored body has patched bytes. Exactly one
of one and one of 37 equal-sized FDEs match. The CIE, full CFA program,
personality, exception data and call sites agree at FDEs 0x121e430 and
0x126068c, LSDAs 0x2d02bc and 0x307310.

The [audit](audit.py) also checks the two formatter register calls,
three register deallocation calls, both lazy vtables, the configuration
and program cells, literal programs and source locations. The local
move location is `archive.rs` line 113 column 17. The captured location
is `l1/src/abci/engine.rs` line 514 column 35. One local Once location
corresponds to two equal records in the target. These are per-site
bindings and leave a whole-link placement gap.

Of 43 distinct code and PLT destinations, 19 have matching complete
helper code outside RELA in this build. Six compiled helpers differ.
The reduced probe uses boundaries for scan and move. The home display
and BTree iterator differ in instruction selection, and the BTreeSet
and shlex collectors have different sizes. The independent 469-byte
shlex rebuild is checked separately. The remaining 18 are externals
or PLT. The other helper records confer no new byte credit here.

## Reproduce

From the repository root on Linux x86-64 with the offline Cargo cache,
Rust 1.95.0, GNU binutils 2.42, GNU tar 1.35, Python 3.12 and Capstone 5.0.7,
run the following commands.

```sh
p=research/work-items/RE-009-node115-abci-daily-archive
bash "$p/build.sh" | cmp - "$p/offline.log"
python3 -B tests/test_abci_daily_archive_115.py -v
cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --offline --locked -j1 --lib engine::daily_archive
cargo +1.95.0 test --manifest-path src/node115-abci/Cargo.toml --offline --locked -j1 --release --lib engine::daily_archive
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Build and fixture output](offline.log) and [component tests](component.log)
were collected on Boat in an isolated checkout. The [build](build.sh)
uses the maintenance probe lock for anyhow, chrono and jemalloc and
checks the shlex crate checksum against the directory-copy lock. Rust
imports the cross-crate [directory and quoting code](deps.rs) under
ThinLTO with checked arithmetic. These are reproducing flags for a
static profile. A rebuild with the Rust sources installed first failed
the caller-location check at `0x646ea38`. It encoded the local toolchain
path for `library/std/src/sync/once.rs` instead of the 76-byte compiler
path in the target. The build now uses `--remap-path-prefix` for the
standard library source directory, with the checked rustc revision.
It still requires equality of all 24 location bytes and the pointed-to
source path there. The mismatch for the independent archive source at
`0x646e840` remains recorded. The public injected-I/O API has its own tests. The
two builds agree on the static observations. A third build stripping the
quotes gives identical owner instructions and fails the data check.
Individual bit flips in all 5,270 bytes are detected by the code or
operand checks. Frame and extent mutations are rejected separately.

No captured execution, production environment access, archive publication,
complete ABCI equivalence or milestone credit is claimed. A remaining
question is whether one compilation can emit the filtered join, basename
collector and owner together with identical dependent relocations.
