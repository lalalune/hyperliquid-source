# RE-002 · Which objects fill the data sections of node #115, and which equal a build?

- Issue #11363 (parent #3929). Component: whole ELF, data sections. No window is registered, no gate is requested.
- Target: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF virtual addresses.
- Status: observation. The partition uses the target alone. The comparison uses compiled objects. The captured node was only read.

The earlier audits counted pointers by class. This packet gives every byte of `.rodata`, `.data.rel.ro` and `.data` to an
object with a start and an end, compares the objects with builds of harnesses already in this repository, and lists the owners.

## Result

| Section | Bytes | Equal to a build | Equal, callee differs | No rule |
| --- | ---: | ---: | ---: | ---: |
| `.rodata` | 7,792,192 | 5,982,997 (76.8%) | 0 | 0 |
| `.data.rel.ro` | 964,136 | 414,832 (43.0%) | 33,704 | 0 |
| `.data` | 66,536 | 40,331 (60.6%) | 0 | 0 |

| Section | Kind | Objects | Bytes | Equal | Callee differs |
| --- | --- | ---: | ---: | ---: | ---: |
| `.rodata` | jump table | 19,974 | 4,420,868 | 3,332,892 | 0 |
| `.rodata` | binary data, referenced | 1,623 | 2,562,571 | 2,378,570 | 0 |
| `.rodata` | text, referenced | 20,823 | 483,039 | 119,310 | 0 |
| `.rodata` | text, length from a slice | 7,015 | 220,825 | 134,151 | 0 |
| `.rodata` | constant loaded by code | 2,395 | 35,698 | 9,995 | 0 |
| `.rodata` | alignment zeros | 5,614 | 22,342 | 466 | 0 |
| `.rodata` | binary data, not referenced | 163 | 19,178 | 56 | 0 |
| `.rodata` | binary data behind text | 398 | 12,753 | 1,324 | 0 |
| `.rodata` | powers of ten, f64 | 12 | 4,656 | 2,656 | 0 |
| `.rodata` | relative string table | 73 | 4,192 | 8 | 0 |
| `.rodata` | text, not referenced | 107 | 3,985 | 3,200 | 0 |
| `.rodata` | zero bytes, referenced | 48 | 879 | 89 | 0 |
| `.rodata` | NUL-separated text | 18 | 614 | 0 | 0 |
| `.rodata` | powers of ten, u64 | 2 | 280 | 128 | 0 |
| `.rodata` | powers of ten, u32 | 6 | 240 | 80 | 0 |
| `.rodata` | zero bytes, not referenced | 1 | 72 | 72 | 0 |
| `.data.rel.ro` | Rust vtable | 12,581 | 438,720 | 233,192 | 31,792 |
| `.data.rel.ro` | panic location | 8,475 | 203,400 | 65,040 | 0 |
| `.data.rel.ro` | string slices | 3,523 | 114,272 | 77,184 | 0 |
| `.data.rel.ro` | tracing metadata | 571 | 68,520 | 29,040 | 0 |
| `.data.rel.ro` | C++ vtable | 378 | 48,032 | 0 | 0 |
| `.data.rel.ro` | function pointer table | 225 | 25,376 | 2,632 | 40 |
| `.data.rel.ro` | struct with pointers, type undecided | 167 | 22,808 | 552 | 112 |
| `.data.rel.ro` | C++ type info | 720 | 15,208 | 0 | 0 |
| `.data.rel.ro` | tokio task table | 153 | 12,240 | 320 | 1,760 |
| `.data.rel.ro` | string pointer table | 200 | 10,328 | 6,136 | 0 |
| `.data.rel.ro` | zero words after a record | 197 | 2,344 | 160 | 0 |
| `.data.rel.ro` | zero words, referenced | 109 | 1,736 | 256 | 0 |
| `.data.rel.ro` | plain words, type undecided | 140 | 1,152 | 320 | 0 |
| `.data` | struct with pointers, type undecided | 585 | 41,696 | 34,824 | 0 |
| `.data` | zero words, referenced | 128 | 10,536 | 2,520 | 0 |
| `.data` | plain words, type undecided | 357 | 8,624 | 1,529 | 0 |
| `.data` | zero words after a record | 264 | 4,616 | 1,344 | 0 |
| `.data` | function pointer table | 57 | 504 | 48 | 0 |
| `.data` | string pointer table | 14 | 392 | 16 | 0 |
| `.data` | bytes smaller than a word | 40 | 152 | 50 | 0 |
| `.data` | string slices | 1 | 16 | 0 | 0 |

Jump tables of registered functions: 3,308,984 of 3,538,628 bytes are equal. 882,240 bytes belong to functions without a window.

Equal means: a compiled function is paired with a function of the node, one relocation of it names the object, and the complete
compiled object has the content found at the address the node's own operand gives. Objects of "callee differs" have equal bytes
of their own, but at least one function pointer leads to a body other than the compiled one. Both are shown apart.

### Owners

Bytes of the objects reached by code of one owner only, and by several. An object is closed for its owners when no uncompared
function reaches it. [results.json](results.json) has all owners; [objects.tsv.xz](objects.tsv.xz) has one line per object
(address, size, kind, equal bytes, owners).

| Owner | Exclusive bytes | Equal | Shared bytes | Equal | Shared, no uncompared user |
| --- | ---: | ---: | ---: | ---: | ---: |
| vendored-crates | 2,954,167 | 2,576,517 | 163,976 | 104,070 | 46,053 |
| native-libraries | 2,521,588 | 2,216,655 | 1,021 | 653 | 140 |
| (uncompared function) | 1,263,067 | 36,584 | 205,514 | 119,847 | 0 |
| foundation | 691,041 | 642,712 | 30,450 | 20,588 | 17,665 |
| action-wire | 208,762 | 156,352 | 56,782 | 52,177 | 20,577 |
| staking | 115,870 | 114,781 | 11,827 | 9,334 | 2,800 |
| rust-core | 104,973 | 83,578 | 17,670 | 14,006 | 9,109 |
| evm | 95,200 | 73,500 | 7,048 | 4,170 | 1,417 |
| assets | 75,465 | 72,934 | 12,353 | 6,184 | 1,342 |
| exchange | 69,809 | 63,911 | 8,560 | 5,435 | 2,429 |
| abci | 67,602 | 16,564 | 14,890 | 3,210 | 4,650 |
| dex-registry | 66,634 | 37,411 | 11,693 | 10,120 | 1,833 |
| rust-std | 53,059 | 39,467 | 15,244 | 12,323 | 4,980 |
| (no reference found) | 36,166 | 4,652 | 0 | 0 | 0 |
| orderbook | 36,017 | 26,537 | 9,521 | 7,024 | 2,885 |
| fees | 28,216 | 26,391 | 6,062 | 3,918 | 1,160 |
| risk | 25,909 | 23,322 | 14,749 | 9,263 | 3,954 |
| (padding) | 22,342 | 466 | 0 | 0 | 0 |
| consensus | 16,178 | 11,673 | 4,162 | 3,336 | 931 |
| info-api | 15,206 | 4,036 | 4,169 | 2,743 | 1,526 |
| rust-alloc | 13,355 | 4,024 | 13,389 | 7,555 | 3,156 |
| vaults | 12,974 | 12,047 | 5,667 | 4,334 | 373 |
| bridge | 10,289 | 4,883 | 6,150 | 4,239 | 872 |
| l1-shared | 8,317 | 6,371 | 3,782 | 2,316 | 373 |
| action-dispatch | 7,630 | 2,876 | 17,957 | 16,083 | 8,748 |
| constants | 7,465 | 5,657 | 1,222 | 518 | 180 |
| node-runtime | 5,829 | 370 | 4,946 | 2,128 | 668 |
| storage | 4,786 | 1,264 | 3,011 | 684 | 385 |
| transport | 4,173 | 193 | 3,523 | 1,559 | 629 |
| evm-rpc | 3,430 | 38 | 2,214 | 707 | 255 |
| serialization | 2,703 | 474 | 832 | 505 | 262 |
| (code without unwind entry) | 908 | 0 | 16 | 0 | 0 |
| compiler-builtins | 56 | 56 | 56 | 56 | 0 |

### What contradicts the registry

A pair whose code is equal and whose data differs shows that the node does not hold that instance.

- [contradictions.tsv](contradictions.tsv): 362 registered windows load other names, constants or pointers than every compiled
  candidate here. Some labels state the contradicted name themselves: `StakingLink::Staker` and `Linked` are `StakingUser` and
  `TradingUser` in the node, `UnvalidatedTemplateRole` is `TemplateRole`, `VoteTrackerInner` is `RawSignatureTracker`, and the
  `NRounds` readers at `0x22a5f70`, `0x4519860` and `0x4d436b0` expect `UsdcNtl`. Code equality of these windows is not affected.
- [debug-names.tsv](debug-names.tsv): 52 `Debug::fmt` windows load a name other than the one in the label. No build is needed for this.
  22 windows labelled `http::uri::InvalidUriParts` print `TryFromIntError` or `SystemTimeError`, which are types of the Rust
  library, and windows labelled `InvalidUri` print `ErrorStack` (openssl). Those labels name the wrong type and crate.
- [location-differences.tsv](location-differences.tsv): 1,338 windows differ only in the source position, because the build used another
  release of the crate, or a local type in place of `primitive-types`. Positions under `z_forks/hyper-fork` stand where builds had `hyper`.
- [unregistered.tsv](unregistered.tsv): 570 functions (247,448 bytes) without a window have equal code and equal data in a build.

A row is a lead: it says that the candidates built here differ. The window may come from a build that was not repeated.

### Crate releases

[versions.tsv](versions.tsv) and [crate-releases.json](crate-releases.json), made by [versions.py](versions.py), compare every panic location under `z_vendor` with the crate sources in the
local cargo cache. For 121 of 131 directories a release has a token at all positions; for 92 it is one release. Examples:
serde_json 1.0.151 or 1.0.152, memchr 2.8.2, bytes 1.11.1, smallvec 1.13.2, tokio 1.53.1, chrono 0.4.38, h2 0.3.26, hyper 0.14.29,
revm-context-interface 41.0.0. Most harness locks in this repository use other releases of serde_json, memchr, bytes and smallvec.
Only cached releases were tried, and small counts of positions are weak. Ten directories have no cached release that fits, among them
ruint, alloy-consensus, indexmap, ethabi, impl-serde and jsonrpsee-core.

## Label and owner corrections

[relabel.py](relabel.py) corrects 165 registered windows whose own node #115 bytes name another type than the label.
[relabels.tsv](relabels.tsv) holds each correction with the old label, the old and new owner and its evidence, and was
written by [make_relabels.py](make_relabels.py). Only `label`, `component` and `dependency` change. Extents, bytes,
sources and comparison fields stay, so the code comparison of each window still holds: these bodies have the same
shape for the labelled type and for the node's type. The note `[relabelled by RE-002-node115-data-objects: ...]` at the
end of each new label gives the evidence.

| Evidence | Windows | Rule, checked against the target by `relabel.py` |
| --- | ---: | --- |
| debug | 42 | A derived `Debug` passes the type's name with its length. The function passes the name in the row and not the labelled one |
| debug (Option) | 15 | `Option<T>::deserialize` passes the name of `T` with its length: `ExpiresAfter`, `UsdcNtl`, `Ltv`, `Ntl` and `Oid` where labels said `BookOrderKey`, `NRounds` or `Wei` |
| serde | 108 | A build of the labelled type produced a serde text, for example `struct VoteTrackerInner with 3 elements`, that occurs nowhere in the node. The node has the other text, for example `struct RawSignatureTracker with 3 elements` |

The types of the Debug names come from the sources of the crate releases in versions.tsv and from the Rust 1.95 library.
20 windows labelled `http::uri::InvalidUriParts` are `core::num::error::TryFromIntError`. 5 windows labelled
`http::uri::InvalidUri` are `openssl::error::ErrorStack`. Others are `std::time::SystemTimeError`,
`core::num::dec2flt::ParseFloatError`, `core::net::parser::AddrParseError`, `alloc::ffi::c_str::NulError`,
`openssl::ssl::error::ErrorCode`, `chrono::format::ParseError`, `secp256k1::key::InvalidParityValue`,
`jsonrpsee_types::error::ErrorObject` and `hyper::proto::h1::encode::NotEof`. Three remain uncertain, and their labels say
so: `Elapsed` (tokio or tower), `Error { message }` (rocksdb 0.21.0 has the only such type among the vendored releases)
and `Length` (crate not determined). Ten Debug leads stay as they are, because their Debug is written by hand or the
type is an enum: `Box<dyn Any>`, lz4_flex `CompressError`, ruint `FromUintError`, rustc_hex `FromHexError`, http
`HeaderValue` and `Version`, h2 `SettingsFlags` and `Ptr`.

Owners change for 96 of the windows. A new owner comes from
[RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md) only when its rule is `own-type` for the type the
node names. Otherwise the type's library decides: `rust-core`, `rust-std`, `rust-alloc` or `vendored-crates`.

Two more windows, `node115-w20-serde-core-1828850` and `node115-w20-serde-core-2fae740`, read `UsdcNtlScaleSerde` where
their build had `VaultOwnership`. They are left as they are, because
[RE-001-node115-wave20-consolidation](../RE-001-node115-wave20-consolidation/README.md) rebuilds them from its own records
and its test pins them. Windows whose label marks an unequal comparison keep the words `unmatched same-extent candidate`.

| Old owner | New owner | Windows |
| --- | --- | ---: |
| foundation / vendored-crates | foundation / rust-core | 22 |
| foundation | l1-shared | 21 |
| foundation / vendored-crates | action-wire | 15 |
| foundation / vendored-crates | staking | 8 |
| foundation / vendored-crates | l1-shared | 7 |
| abci | l1-shared | 6 |
| foundation / vendored-crates | foundation | 5 |
| foundation / vendored-crates | node-runtime | 3 |
| foundation / vendored-crates | foundation / rust-std | 2 |
| foundation | staking | 2 |
| foundation | consensus | 2 |
| foundation / vendored-crates | foundation / rust-alloc | 1 |
| foundation / vendored-crates | fees | 1 |
| foundation | node-runtime | 1 |

```sh
python3 research/work-items/RE-002-node115-data-objects/relabel.py    # 165 corrections, evidence failed 0, all in the registry
```

## Method

1. [scan.py](scan.py) disassembles every FDE and the code outside FDEs, and records each RIP-relative reference with its width.
2. [partition.py](partition.py) assigns kinds. Object starts are the addresses that code or a relocation refers to.
3. [build.py](build.py) rebuilds committed harnesses (rustc 1.95.0, `--locked --offline`, at most three jobs). It adds `-C save-temps`,
   a no-op linker and `--remap-path-prefix` to the `z_vendor` paths of the node. [native.py](native.py) compiles tables of locked C crates.
4. [compare.py](compare.py) pairs functions and walks their relocations; [report.py](report.py) joins everything.

### Rules for a kind

| Kind | Evidence in the target |
| --- | --- |
| jump table | A function takes the address with `lea` and has a `movsxd` from a scaled index. Each `i32` cell plus the table address is an instruction boundary of that function. The table ends at the first cell that is not, or at the next referenced address |
| relative string table | As above, but each cell leads to text in `.rodata` |
| panic location | Pointer to text ending in `.rs`, its length, then nonzero line and column |
| Rust vtable | Function or null, size, alignment (power of two that divides the size), then function pointers only. A slot that points to another vtable is a supertrait |
| C++ type info, C++ vtable | Relocation against a `__cxxabiv1` class; offset-to-top, pointer to such a type info, then functions |
| tracing metadata | Four string slices, a callsite in `.data`, a vtable, and a file name ending in `.rs`, in the order of `tracing_core::Metadata` |
| tokio task table | Seven functions and three small offsets |
| string slices, string pointer table, function pointer table | Only pairs of pointer and length of UTF-8 text; only pointers to `.rodata`; only function pointers |
| constant loaded by code | A memory operand reads it. The operand gives the width |
| text | UTF-8 without control characters. "Length from a slice" has an exact end; other text ends at the next object |
| powers of ten | Equal to 10^n in the stated format, at least six in a row |
| binary data, struct or words "undecided" | Referenced, but the target does not decide the type. Many are named by the comparison |

The last group, the bytes marked "not referenced" and "behind text" are what the target-only rules leave open.

The boundary rule was tested against compiled objects, which it does not use. All 7,884 compiled jump tables (3,332,892 bytes) have both ends on a boundary and none was found too long or too short. Both ends agree for 12,573 of 12,573 other objects in `.data.rel.ro`, 11,325 of 12,033 in `.rodata` and 276 of 281 in `.data`.

### What each comparison proves

- **Jump table.** Each compiled cell leads to the same offset of the function as the node's cell. The `.text` window alone does not show this.
- **Location, slice, vtable.** Lengths, lines, columns, sizes and alignments are equal bytes. Each pointer leads to an equal object or
  to an FDE whose body equals the compiled function outside relocation fields. A pointer present on one side only is a difference.
- **Constants and text.** Equal bytes at the address that the same instruction of the node uses.
- **Tables of C libraries** (`native:` sources). Found by content and then checked for a reference from registered native code. The node's GCC build is
  not repeated, so equality of the content is shown, not the order of objects.
- A small compiled function can stand for several functions of the node. Each is checked against its own data.
- Nothing is copied from the node to the compiled side. Harness sources are the ones already committed. Final placement,
  section order and string merging of the original link are not shown.

### Sections that are not partitioned here

| Section | State |
| --- | --- |
| `.rela.dyn` (1,457,352) | One 24-byte entry per pointer slot. `rela_bytes_by_slot` gives the entries whose slot lies in an equal object. The addresses in them are layout, so they are accounted for and not compared |
| `.got` (60,672) | `got_bytes` splits the slots by destination and by whether every function that uses the slot is registered |
| `.init_array`, `.fini_array` | All 169 entries attributed by [RE-002-i3929-rr04-data-and-executable-integration](../RE-002-i3929-rr04-data-and-executable-integration/README.md) |
| `.tdata` (2,848) | 2,632 bytes (jemalloc's `tsd`) equal in [RE-001-i11363-w16-jemalloc-tls-initializer](../RE-001-i11363-w16-jemalloc-tls-initializer/README.md). `compare.py` does not follow thread-local operands |
| `.gnu.version_r` (960) | Rebuilt by [RE-001-i11363-w46-elf-verneed-rebuild](../RE-001-i11363-w46-elf-verneed-rebuild/README.md) |

### Data compared before this packet

| Range | Packet | Bytes | Equal here too |
| --- | --- | ---: | ---: |
| `0x481928..0x482150` | RE-015-node115-constants-cgu-data-identity | 2,088 | 2,070 |
| `0x64111d8..0x6411450` | RE-015-node115-constants-cgu-data-identity | 632 | 544 |
| `0x6410ce8..0x64111d8` | RE-015-node115-constants-cgu-data-identity | 1,264 | 1,264 |
| `0x4671d0..0x467448` | RE-015-i3909-static-config-factor-and-predicates | 632 | 0 |
| `0x63f8788..0x63f8c78` | constants-static-name-flow-115 (names read, not compared with a build) | 1,264 | 1,264 |
| `0x940c50..0x940d18` | RE-001-i11363-w47-fork-hardfork-name-tables | 200 | 0 |
| `0x64be9c8..0x64bea90` | RE-001-i11363-w47-fork-hardfork-name-tables | 200 | 0 |
| `0x64da4c0..0x64df190` | RE-001-i11363-w17-jemalloc-descriptor-bytes (81 objects, 18,736 bytes of this range) | 19,664 | 0 |
| `0x64f06c0..0x64f0718` | RE-001-i11363-w45-static-config-object | 88 | 0 |
| `0x94480c..0x94486c` | RE-001-i11363-w27-decimal-scale-thresholds | 96 | 0 |
| `0x944898..0x944930` | RE-001-i11363-w27-decimal-scale-thresholds | 152 | 0 |
| `0x9447a4..0x9447cc` | RE-001-i11363-w27-decimal-scale-thresholds | 40 | 0 |
| `0x9447e4..0x94480c` | RE-001-i11363-w27-decimal-scale-thresholds | 40 | 0 |
| `0x94486c..0x944894` | RE-001-i11363-w27-decimal-scale-thresholds | 40 | 0 |
| `0x9449cc..0x9449f4` | RE-001-i11363-w27-decimal-scale-thresholds | 40 | 40 |
| `0x9449f4..0x944a1c` | RE-001-i11363-w27-decimal-scale-thresholds | 40 | 0 |

## Reproduce

```sh
p=research/work-items/RE-002-node115-data-objects
(cd $p && sha256sum -c MANIFEST.sha256)
python3 $p/verify.py                       # offline, seconds: partition, compiled digests, pointers
python3 -m unittest tests.test_node115_data_objects
# the comparison itself (network only for locked crates that are not cached)
python3 $p/scan.py
python3 $p/compare.py sysroot "$(rustc +1.95.0 --print sysroot)"/lib/rustlib/x86_64-unknown-linux-gnu/lib/*.rlib
python3 $p/native.py
python3 $p/build.py $(cat $p/harnesses.txt)
python3 $p/report.py
```

Python 3.12, Capstone 5.0.7, rustc 1.95.0 (59807616e), Apple clang for `native.py`. `verify.py` recomputes the digest of all equal
ranges from the node. The committed digest was made from the compiled side only. Raw output: [offline.log](offline.log).
Owner numbers depend on the window registry; `registry_commit` in results.json names its state.

## Limits and next question

- The equal share depends on which harnesses were built ([harnesses.txt](harnesses.txt)). Committed harnesses that were not built, and
  windows without a committed source, give no data comparison. Nothing here withdraws or adds a window.
- Objects the target does not name keep a kind such as "type undecided". `.bss` has no file bytes and is not covered.
- Two functions with equal code outside relocations and equal data cannot be told apart.
- `native.py` found no equal content for 69 compiled tables, for example zlib's `crc_braid_table`, the zstd `divsufsort` tables
  and BLST's `NEG_G1`. These were built with other options or are not in the node.
- Next: rebuild the RE-008, RE-010 and RE-011 harnesses with the names in contradictions.tsv and the releases in versions.tsv. That should
  turn their differing tables and locations into equal ones. C++ vtables and type info (rocksdb, snappy) are not compared: no C++ build was made here.
