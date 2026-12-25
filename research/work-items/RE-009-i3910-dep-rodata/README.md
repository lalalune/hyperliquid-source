# RE-009 #3910 · Read-only inputs of the Storage dependencies

Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses throughout. [Scope](scope.json) freezes the 55
instructions that referred to 20 uncovered `.rodata` starts in the Storage
dependency scan at `ff4f64cdc1ce52546e824625647824f2a264e3a4`.

**20 complete constants, 1,288 of 1,288 bytes raw equal.** All are
dependency inputs. This adds zero first-party code bytes. The original 16
consumer registrations retain their existing ownership.

| #115 addresses | Rust input | Total B | Dependency |
| --- | --- | ---: | --- |
| `0x451530` | One 16-byte `str::to_uppercase` SIMD constant | 16 | rust-alloc |
| `0x464a88`, `0x947209`, `0x94725e`, `0x947260` | shlex NUL debug and display, empty quote, progress assertion | 95 | vendored-crates |
| `0x481370`, `0x48156c`, `0x5f73fb`, `0x7bd823`, `0x919b18`, `0x92ae0c`, `0x938571` | Seven copies of the futex Once diagnostic | 420 | rust-std |
| `0x5f405b`, `0x5f448e` | Base64 STANDARD engine and UTF-8 expectation | 335 | vendored-crates |
| `0x602622`, `0x7bd742` | Two RocksDB read-options errors | 304 | vendored-crates |
| `0x604e4a` | Tokio blocking task repeat error | 45 | vendored-crates |
| `0x797980` | Three EIP-7702 message lengths in enum order | 24 | vendored-crates |
| `0x947200`, `0x947236` | Slice bounds and unreachable diagnostics used in shlex | 49 | rust-core |

## Evidence

Change types: non-ui

Test results: The Linux and local static checks emitted identical [records](records.json)
and addition digests. The baseline registry contained zero conflicts in 2,344
indexes and shards. The repository data comparator accepted the 20 rows in
isolation. See [offline.log](offline.log) for counts, warnings and negative results.

Proof of change: [extract.py](extract.py) selects compiler inputs from actual
ELF relocatable objects by user symbol and PC32 offset. It has no node input.
[compiler.json](compiler.json) retains full object hashes, symbol names,
section sizes, offsets and raw constants. The 13 distinct values total 776 bytes.
[compiled.bin](compiled.bin) repeats them in placement order when the linker
kept separate copies. There are no data relocations, masks or byte substitutions.

Runtime logs: All work was offline. The two builds compiled Rust only. Neither the
node nor a compiled probe ran. The RocksDB harness supplies bindings only, and
the two final link steps in [build-read.sh](build-read.sh) are disabled. Their
saved post-ThinLTO objects supply the data. No native RocksDB link is claimed.

### Identity and placement

* [build.sh](build.sh) uses rustc 1.95.0, its alloc sysroot and the vendored
  Tokio 1.52.3 runtime, shlex 1.3.0 and base64 0.20.0. The uppercase load selects
  one aligned element of a 112-byte `.rodata.cst16` pool. The others are whole
  sections. The 323-byte engine includes the three-byte prefix, the standard
  alphabet and all 256 inverse entries. The seven 60-byte messages originate at
  `std/src/sys/sync/once/futex.rs:91` in the earlier compiler capture.
* The [account](../RE-009-i3910-account-link/) and
  [pinned read](../RE-009-i3910-pinned-account-read/) probes reproduce the
  exact 189-byte error and 569-byte get-pinned compiler bodies. The length
  table is 28, 36 and 28, each a little-endian u64. Its message pointers
  lie elsewhere and are excluded.
* [placement.py](placement.py) receives only the compiled values, the 17
  neighboring registry anchors and a filtered `.rodata` view. It receives no
  consumer text or operand values. All 20 candidate intervals are filled at once
  with 0xcc, then 0x90. The two predictions agree. Most objects touch a known
  neighbor. Two use unique disjoint contexts ending in the null-data assertion
  or starting at ClientBlock hash text. The Tokio context `conn.ping_pong` occurs
  three times, so its preceding registered object is required. The last five
  shlex inputs pack backwards from the following registered object in compiler
  symbol order. These layout hypotheses came from earlier inspection of this
  image. They are conditional on those neighbors and order.
* After placement, [users.py](users.py) imports the earlier Rust templates from
  [uppercase](../RE-010-node115-vaults-code-pair/),
  [shlex](../RE-009-i3910-restore-drops/),
  [value drops](../RE-009-i3910-value-drops/),
  [database FFI](../RE-009-i3910-db-ffi/),
  [point task](../RE-009-i3910-point-task/) and
  [account-link](../RE-009-i3910-account-link/). [verify.py](verify.py)
  checks 16 complete FDE extents and previously placed code against #115.
  The 14,098 consumer bytes include 414 four-byte linker fields and seven
  three-byte TLS instruction rewrites, each checked with the repository's
  register-preserving relaxation rule. The other 12,421 bytes match the prior
  compiler templates. All 55 selected PC32 operands agree with the predicted
  addresses and RIP-relative instruction ends.

### Negative results and limits

Substring matching gives 36 locations for the Once message, 56 for two single
quotes, and 151 for the unreachable prefix. Exchanging identical Once and
RocksDB copies between callers fails the independent PC32 checks. The replay
also rejects 1,288 one-byte flips, both one-byte shifts per object, a missing
marker and a changed engine length.

Capstone 5.0.7 reports a two-byte displacement at `0x141d939` for the
eight-byte instruction `66 0f 6f 05 ef 3b 03 ff`. Filtering on `disp_size == 4`
lost that use. The check now requires the exact MOVDQA opcode, RIP-relative
addressing, the PC32 field at +0x4d ending at the instruction boundary,
a 16-byte read and the decoded destination.

Several newly compiled users have different sizes from the historical
functions. Their data is independently reproducible. Only the two equal
consumer hashes above are asserted for this fresh build. This bounded result
does not address other sections, indirect dispatch or the Storage identity gate.

### Replay

From repository root with the pinned artifact, Python and Capstone installed,
use the first three commands. Regeneration additionally requires Linux x86-64,
GNU ar, pyelftools, Rust 1.95.0, libclang and the cached locked dependencies.
The [source checksums](inputs.sha256) and [upstream notices](NOTICES) accompany
the inputs.

```sh
p=research/work-items/RE-009-i3910-dep-rodata
sha256sum -c "$p/inputs.sha256"
python3 -B -O "$p/verify.py" --registry
mkdir -p work
bash "$p/build.sh" work/dep-rodata-probe
bash "$p/build-read.sh" work/dep-rodata-read
python3 -B "$p/extract.py" work/dep-rodata-probe work/dep-rodata-read
```
