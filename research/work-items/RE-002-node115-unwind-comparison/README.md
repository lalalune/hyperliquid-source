# RE-002 #11364 · Unwind records and exception tables of compared functions, in bulk

- **Target**: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc/cargo 1.95.0 (59807616e 2026-04-14), `--target x86_64-unknown-linux-gnu`; first on an arm64 Mac
  (Rust objects only), then on an x86-64 Ubuntu 24.04 host with GCC/G++ 13.3.0-6ubuntu2~24.04.1, the compiler the node's
  `.comment` names, where the C and C++ objects of build scripts are read too
- **Question**: do the `.eh_frame` and `.gcc_except_table` records of functions whose code already matches
  also match the compiled objects, and can `.eh_frame_hdr` be derived?
- **Static only**: the node is parsed. The harness crates are compiled, never linked or run.

## Result

| | Functions | FDE bytes | Exception tables | Table bytes |
| --- | ---: | ---: | ---: | ---: |
| All FDEs of the node | 135,313 | 7,803,680 | 52,682 | 2,667,338 |
| Registered as compared, one complete FDE | 120,961 | 6,684,904 | 43,420 | 1,923,310 |
| Code rebuilt here and bound | 106,143 | 5,640,216 | 34,732 | 1,444,196 |
| **Unwind record equal** | 105,838 | 5,624,404 | 34,596 | 1,438,662 |
| Equal except for end-of-object padding | 302 | 15,588 | | 5,467 |
| Any other difference | 3 | 224 | | 67 |
| Equal, and the code is raw-equal in the registry | 67,079 | 3,120,432 | 13,337 | 386,842 |
| Equal, with fewer than 8 code bytes outside relocation fields | 1,351 | 27,400 | 3 | 12 |

`.eh_frame_hdr`: 1,082,516 of 1,082,516 bytes equal.

"Padding" is explained below. [summary.json](summary.json) holds these numbers. No function differs in the call frame
program, the CIE, the personality or the type entries. Every other difference is in the call-site ranges:

### Where the exception table differs

3 windows have no compiled candidate with the record of the node (13 before the rebuilds of 2026-12-23 below).
In each one the code outside relocation fields and the set of landing pads are equal, but the call sites are cut
differently. In the case examined so far, one side gives a landing pad to a call that the other side lists as unable
to unwind. LLVM infers that from the callee: a call to a function that cannot unwind needs no landing pad. So the
table tells apart callees that the caller's code does not.

| Node function | Compiled call sites | Node call sites |
| --- | --- | --- |
| `BTreeMap::from_iter`, `0x23b29b0` (385 B), harness `rsc2_a1_ins` | `274+21` has pad 340 | `0+300` has none |

For this code another harness gives the record of the node, so the function in the first harness is another instance
with the same code. Windows with the result `call-site-ranges` in results.tsv have only such a candidate so far.
The function compiled here is then not the one in the node, or it calls another instance. They are leads.

[RE-005-node115-bincode-fork-container-unwind-records](../RE-005-node115-bincode-fork-container-unwind-records/README.md)
compares three of these windows one by one (`0x232be90`, `0x232c5f0`, `0x232d270`). Its first build had the same
difference, a missing leading call-site row. It got the node's tables from a build that puts the element decoder in
another codegen unit, so LLVM can no longer see that the calls cannot unwind. That agrees with the explanation above.

### The 13 windows, one by one (2026-12-23)

Each window was rebuilt and compared on Linux with the reader of `tools/unwind_compare_115.py`. The ten closed
windows were folded into results.tsv with [amend.py](amend.py), one kept build at a time (the last five rows of
harnesses.tsv); those builds also bind 91 to 266 registered windows that have no committed row yet, which amend.py
leaves out. In every case LLVM's view of one callee
decides the table: if the callee is defined in the caller's codegen unit and cannot unwind, the call needs no row.

Packets that recorded the ledger's verdict of a window before such a fold (RE-002-i11364-unwind-sweep-w1,
RE-002-i11364-build-variants, the 13-window records of RE-002-i11364-callsite-windows) accept the change through
`compare.closed_by_kept_build`: the recorded verdict was open, the row is now `equal`, its record digest is the
node's own and the harness row it names carries amend.py's note. Any other change of the verdict, equal to open
included, still fails their checks.

| Window | Callee that decides | Direction | Build that gives the #115 record | Result |
| --- | --- | --- | --- | --- |
| `0x232be90`, `0x232c5f0`, `0x232d270` | `u64` element decoder | must look unwindable | [container harness](../RE-005-node115-bincode-fork-container-unwind-records/README.md), 3 units, `--cfg apart="int"` | equal |
| `0x3bfa110` | placeholder `rebuild_keyed` | must look unwindable | `src/node115-risk-spot-keyed-refresh` as on main (the placeholder has a panic path) | equal |
| `0x564a410` | placeholder `sk_from_slice` | must look unwindable | [wave4 harness](../RE-012-i3927-node-runtime-first-party-logic-wave4/README.md), placeholder in module `m_sk` | equal |
| `0x3f0e920`, `0x3f0eb10` | placeholder inner vote functions | must look unwindable | [bridge wave4 harness](../RE-011-i3917-bridge-fde-wave4/README.md), placeholders in module `inner` | equal |
| `0x3f1b650`, `0x3f219a0`, `0x3f25bd0` | tail call at `+0x3b` | must look `nounwind` | [codec census](../RE-002-node115-deps-wave-codec/README.md), the packet that registers them, one unit | equal |
| `0x5a4e770`, `0x5a4c620` | `Arc::<T>::drop_slow` of an upstream crate, reached through the GOT | must look `nounwind` | none yet | open |
| `0x1542210` | none: same calls, the second row starts at another instruction (below) | | | open |

For the three `Result<_, serde_json::Error>` drops, #115 has no row for `0..0x44`. That region holds the call to
`sdallocx` and the tail call at `+0x3b`, which in #115 goes to `0x3f3b450`: a 189-byte drop without exception
table, registered as `drop_in_place::<(String, String, Option<..>, Vec<..>, u64, u64)>`. The committed rows came
from harnesses whose tail callee LLVM cannot prove `nounwind` (the `Hip3Schema` harness keeps the row at 1, 2, 4, 8,
16 and 32 units for `alt_state_decode`). The packet that registers the windows,
[RE-002-node115-deps-wave-codec](../RE-002-node115-deps-wave-codec/README.md), had timed out in the full run
(harnesses.tsv row 1014). Its single-unit build gives the #115 record both for its `VecDeque<String>` instance and
for the tuple above, which it now also decodes; with 16 units only the tuple and one probe type do. The tuple's own
drop compiles to the code and unwind record of `0x3f3b450`.

For `0x1542210` (`BTreeMap::drop`, harness `probe_sort` of RE-002-node115-sysroot-btree-sort-wave1) the calls and
landing pads agree. The compiled table has rows `0+0xbb` (no pad) and `0xbb+0x1b` (pad `0xf8`); #115 has `0+0xd1`
and `0xd1+0x05`. The call at `+0xd1` (`<D72 as Drop>::drop` in the harness) gets the same pad, but in #115 its
range starts at the call, in the harness 22 bytes earlier, at the argument set-up after `call r15`. No callee
changes that, so this is a different instance or different IR before the call. It stays open.

For `0x5a4e770` the post-LTO IR of the harness shows the cause: `drop_slow` is defined `nounwind` in the module of
crate `dep`, but the caller's module only has a declaration without `nounwind`, and LLVM does not import
`noinline` functions. #115 still reaches `drop_slow` through the GOT, so there the caller sat in a unit that defines
`drop_slow` while the symbol stayed preemptible. Moving the enum into `dep` gave that, but also turned the direct
call to `UnwindDrop352::drop` into a GOT call, so the code no longer matched. Which crate layout gives both is open.

### C and C++

Of the rebuilt windows, 12,331 are C, C++ or assembly (`native-libraries` in the registry). 12,331 of them have the record of the node: 614,740 FDE bytes and 4,680 exception tables of 140,673 bytes. They were compiled on Linux by the build scripts of the
[native census probes](../RE-002-node115-native-libs-wave2-census/README.md) with the system GCC/G++ 13.3.0-6ubuntu2~24.04.1,
the version the RocksDB, jemalloc and Zstandard source-link packets use. Their FDEs come from GCC and the GNU assembler, not LLVM,
and LLD keeps them as they are.

GCC moves the unlikely paths of a function into a separate `.cold` part with its own FDE and exception table. A cold
part is often a few landing pads with the same code in many functions, so the code binds it to many windows. Its call
frame program then tells them apart, since it starts from the frame state of its parent at the split. Such candidates
with another program are not counted: a window is equal only through a candidate with its own record.

The table of a cold part keeps all action records of the parent, even those no call site of the cold part uses. Their
type entries are link-time fields too, so the reader walks every action record up to the type entries, not only those
that call sites reach. This changes the types of 40 tables of the node, all of them C++ cold parts. The RocksDB probe
was built a second time after that change, which is why it appears twice in harnesses.tsv.

### `.eh_frame_hdr`

The 1,082,516 bytes follow from the 135,313 FDEs alone: version and encodings `01 1b 03 3b`, the distance to
`.eh_frame`, the count, then (function start, FDE) pairs relative to the section, sorted by start. The derived
section is equal byte for byte (SHA-256 `f5b75e576a2eb73c5f41dec52ace27c4a1f12ea57ed6468ab315140ba14c4bc9`).
It needs the final layout of `.text` and `.eh_frame`, so it proves nothing about the source. A rebuilt node gets
it right once the records are right.

### Four extra padding bytes mark the end of an object file

LLVM pads each FDE to four bytes and the last one of an object to eight. In the 326 sysroot objects with code
(3,595 FDEs), the 215 FDEs with four extra `DW_CFA_nop` bytes are all the last of their object, and no other FDE
has them. LLD keeps the bytes. The result `padding` means that the four bytes occur on only one side.
A marked FDE indicates final position under this alignment rule. An unmarked FDE can also be final when it
already ends at eight-byte alignment. The [padding positions](../RE-002-i11364-padding-positions/README.md)
classify the 302 rows above (50 padded in the node and 252 in the compiler candidates). The historical
counterexample at `0x5cf0700` now has an equal record in this ledger. The earlier unwind packets strip the same bytes.
457 FDEs of the node carry the mark. Each one ends an input object. Objects whose last FDE needs no extra bytes
are not marked, so 457 is a lower bound for the number of objects with FDEs.

## Method

[tools/unwind_compare_115.py](../../../tools/unwind_compare_115.py) reads a relocatable object or a linked image
with symbols, and compares one function with one node address:

```sh
python3 tools/unwind_compare_115.py OBJECT SYMBOL 0x2cd7d90
```

It compares the FDE range, the call frame program with padding, the CIE, the personality routine, and the
exception table byte for byte. Link-time pointers are compared by what they name: the LSDA pointer by the table
it selects, the personality and the type entries by symbol through their `DW.ref` slot. `rust_eh_personality` is
`0x5cad7b0`, a raw-equal window. The exit status is 0 if everything is equal, otherwise the result names the cause.

[compare.py](compare.py) does this in bulk. It compiles a harness crate and reads every ELF object of the build.
Each compiled function is compared with every registered window of the same length that has equal code outside the
relocation fields. That is the rule the registry uses for `relocation_qualified`. Only windows over one complete
FDE take part. [results.tsv](results.tsv) has one row per window: start, result, hash of the best compiled record,
number of distinct compiled records seen for that code, code bytes outside relocation fields, harness and symbol
number ([harnesses.tsv](harnesses.tsv), [symbols.tsv](symbols.tsv)).

Code is equal if every byte outside relocation fields is equal. Where the linker may rewrite an instruction around a
field (`GOTPCRELX`/`REX_GOTPCRELX` loads and calls, TLS general dynamic, `GOTTPOFF`), those bytes must be unchanged or
rewritten exactly as the x86-64 psABI allows, checked by `relaxation_bytes` of
[tools/byte_progress.py](../../../tools/byte_progress.py); the rest of the instruction, such as its REX prefix, must
stay equal. C code built with `-fPIC` needs this, because LLD relaxes its GOT loads.

On the Mac, three changes make the crates build without a Linux C toolchain: cargo gets an empty jemalloc library, build
scripts get stubs for the C compiler and `ar`, and the linker is `/usr/bin/true`. Only Rust objects are read there. On
Linux the build scripts run as they are, and only the final link is skipped (`-C linker=/usr/bin/true` in `RUSTFLAGS`,
which with `--target` does not reach the build scripts). Every ELF object of the build is read, including the C and C++
objects that `cc` writes below `build/*/out`.

The harness `work/native/rocksdb0210-zlib131` is the census probe
[rocksdb0210](../RE-002-node115-native-libs-wave2-census/rocksdb0210/Cargo.toml) with the lock
[rocksdb-zlib131.lock](../RE-002-node115-rocksdb-snappy-source-link/rocksdb-zlib131.lock), as the RocksDB source-link
packet builds it.

A harness name that ends in `@16` was built in the rematch run for uncompared functions, through the same `add_objects`
code, with opt-level 3, thin LTO, overflow checks and 16 codegen units set through `CARGO_PROFILE_RELEASE_*`. Its
ledger was added with `--merge`. All other crates use their own profile.

## What this proves, and what it does not

- The binding is the code, not the call targets. The compiled function can be a twin of the registered source:
  another type, or another harness, with the same code. The table counts windows where only fewer than eight code
  bytes lie outside relocation fields; there the code identifies nothing and an equal record says little.
- If the code matches, the unwind record is almost always equal too. The record is therefore a weak extra test for
  most functions. The exceptions above are the useful ones.
- A window counts as equal if any compiled function with its code has its record. results.tsv gives the number of
  distinct records seen for that code, mostly differing in padding only.
- No code window is registered, and no acceptance gate changes. The registry schema has no place for these records yet;
  results.tsv is written so that a later change can import it.
- FDE bytes in the table include the 4-byte CIE pointer, the 4-byte start and, with a table, the 4-byte LSDA
  pointer. These are resolved, not compared as bytes. LSDA bytes exclude alignment between tables.

## Other unwind packets

[prior.tsv](prior.tsv) lists the windows that other packets compared one by one. They are not added to the totals
above. 577 windows from 16 packets. 397 of them were also rebuilt here, with the result 392 equal, 5 padding. The compiled bytes those packets committed (465 call frame programs, 173 exception tables) agree with the node records read by this tool, apart from trailing zeros; 0 disagree.

## Controls

[The test](../../../tests/test_unwind_comparison_115.py) writes node records into an object file and reads them back
through the object reader, then changes one part at a time: range, call frame program, padding, personality, type
name, call site. Every change is rejected with its own cause. A changed function start breaks the derived header in
one byte. `--check` recomputes every row of results.tsv from the node: an `equal` row must have the hash of
the node record, and any other row must not.

## Not rebuilt

[open.tsv](open.tsv) lists every compared window without a rebuilt function, grouped by the packet that holds its body, with
record sizes. 

| Reason | Windows | FDE bytes | Table bytes |
| --- | ---: | ---: | ---: |
| `build-failed` | 686 | 43,120 | 21,844 |
| `native` | 7 | 188 | 4 |
| `not-built` | 10,825 | 779,492 | 329,704 |
| `other-build` | 3,300 | 221,888 | 127,562 |

- `native`: C, C++ or assembly that the Linux builds of the native census probes did not produce.
- `other-build`: a crate of the packet was compiled, but this function did not appear. Those packets combine several
  codegen-unit counts or source variants, and one build has only part of the functions.
- `build-failed`: the crate or file did not compile in this setup. harnesses.tsv has the first error.
- `not-built`: nothing of the packet was compiled yet. Many are reference-placement packets that hold bodies of another
  packet's build.

The other functions of the node have no matched code. Their records are the difference between the first two rows
of the table.

## Reproduce

```sh
p=research/work-items/RE-002-node115-unwind-comparison
python3 $p/compare.py --header --check          # no compiler needed
python3 $p/compare.py --sysroot --build $(cat $p/pilot.txt)
mkdir -p work/native && cp -R research/work-items/RE-002-node115-native-libs-wave2-census/rocksdb0210 work/native/rocksdb0210-zlib131
cp research/work-items/RE-002-node115-rocksdb-snappy-source-link/rocksdb-zlib131.lock work/native/rocksdb0210-zlib131/Cargo.lock
python3 $p/compare.py --build work/native/rocksdb0210-zlib131 $(awk -F'\t' '$2 ~ /^research\// && $2 !~ /(@16|\.rs)$/ {print $2}' $p/harnesses.tsv)
python3 $p/compare.py --report
python3 $p/amend.py NAME TARGET_DIR         # add one kept build to the committed rows, without the full ledger
python3 -m unittest tests.test_unwind_comparison_115 -v
(cd $p && shasum -a 256 -c MANIFEST.sha256)
```

The ledger of a run is kept in `work/unwind-comparison/`. `--report` writes the committed tables from it.
`CARGO_PROXY` and `RUSTC_PROXY` name the rustup proxies if they are not on `PATH`.
