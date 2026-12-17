# RE-008 · Node #115 consensus signing and timeout certificate rows

**Question.** What bytes reach signer recovery, and does an admitted timeout
retain its own signed round after certificate construction?

Component `consensus`, Linux x86-64 node #115, ELF virtual addresses and
half-open extents throughout. The input is `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` plus the working
tree identified in [sources.sha256](sources.sha256). Scope includes the
Rust consensus crate, offline Cargo resolution in its two consuming
manifests, third-party notices and selected catalogue comparisons. No
change to acceptance gates. No captured executable, private key, live
signature generation, chain or network access.

## Reproduce

Run from the repository root with the local target, Python 3.14.10, GNU
objdump 2.47, GCC 16.2.1, rustc 1.95.0 (59807616e, LLVM 22.1.2) and Git.
The before/after driver requires the base revision in local Git. Compiles
use ignored work space or Cargo target directories.

```bash
D=research/work-items/RE-008-node115-consensus-signing
(cd "$D" && sha256sum --quiet -c MANIFEST.sha256)
sha256sum --quiet -c "$D/sources.sha256"
sha256sum --quiet -c "$D/vendor.sha256"
python3 -B "$D/verify.py"
bash "$D/regression.sh"
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
export CARGO_HOME="$PWD/work/re008-signing/empty"
export CARGO_BUILD_JOBS=4
c=src/node115-consensus/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$c"
cargo +1.95.0 test --offline --locked --release --manifest-path "$c"
cargo +1.95.0 clippy --offline --locked --manifest-path "$c" --all-targets -- -D warnings
cargo +1.95.0 check --offline --locked --manifest-path src/hl-node/Cargo.toml
```

## Evidence

Change types: non-ui

Test results: [Offline command log](validation.txt) covers both crate
profiles, Clippy, downstream compilation, targeted repository tests and
static checks. The full sequential repository suite was still running at
capture. The initial repository verification encountered a stale foundation
manifest. A later pass authenticated the target and imports but encountered
a separate storage manifest mismatch. The final retry passed all 5,692
packet manifests and 38,402 entries. No unrelated manifest was edited
for this work. The catalogue check passed after regeneration.

Proof of change: [regression.sh](regression.sh) builds the base crate and
its locked path dependencies from Git, then the changed crate. It feeds the
same logical timeout to standalone admission and TC verification and
records the variant plus the exact body received by the digest primitive.
Base emits 53 bytes including the tag, with four fixed-width words before
the address. Revised emits the 29-byte [timeout fixture](fixtures.tsv)
twice. Injected recovery failure gives TC tag `02` on base and `09` here.
Only the base input has a duplicate stake-lookup field.

Runtime logs: [validation.txt](validation.txt), [selected disassembly](anchors.objdump.txt),
[raw comparison records](records.json) and [compiled sections](rebuilt.hex).
The disassembly extracts use `objdump -d --no-show-raw-insn -Mintel` with
`--start-address` and `--stop-address` set to the relevant FDE bounds. The
addresses, rather than objdump's nearest exported symbol labels, identify
the sites. [verify.py](verify.py) re-reads the ELF and decodes its
`.eh_frame`, RIP displacements, both jump tables and relative dynamic
relocations directly. Its load/store spans are preserved in the records.

### Static observations

* Block wrapper `0x2786870` selects a simple QC, the TC's primary QC, or
  its present additional QC before loading `+0x40` at `0x27868b5`.
  Calls at `0x27868f6` and `0x2786909` resolve to `0x57e8bd0` then
  `0x59d6b80`. The typed Rust front end uses that same block for stake
  membership, full variant 0 serialization and rules. Parent encoding
  follows [the block caller](../RE-008-node115-block-certificate-caller/README.md).
* Timeout wrapper `0x2786a3a` reads the QC's `+0x40`. At
  `0x2786a6e..0x2786af7` the input's words `+68/+70/+78/+30` and
  address `+80` initialize 52 bytes of a 56-byte box. The signature starts
  at `+98`. The tag is 2. The writer at `0x5967d90` reads box `+20`
  first, calls the address writer, then calls `0x5822910` four times.
  The existing `to_bytes` helper describes initialized memory only.
* Signer membership precedes `0x57e8cc4` (digest) and `0x57e8cd6`
  (recovery). At `0x57e8d40` the 29-byte domain at `0x936313` is
  `Hyperliquid Consensus Payload`. The serializer call at `0x57e8da3`
  reaches `0x5823db0`. Its count and write tables at `0x935c44/0x935c58`
  have five signed offsets each. In order the write arms emit tags 0–4
  and call `0x5967060`, `0x5966b90`, `0x5967d90`, `0x5b561e0` and
  `0x5b5b360`. The domain and the once-tagged bytes feed Keccak-256.
* Status writes address `+90`, u64 `+78`, u32 `+a4`, ZigZag i64 `+80`,
  u64 `+88`, then the optional field at zero. `0x4e05ad0` treats
  discriminant 2 as absent. For a present value `0x59cdf40` emits the
  optional map/set pair at `+20` before the independent optional set.
  The final map is at `+58`. In `0x4e057e0`, high-bit-only selects a
  tree and high-bit-plus-one indicates absence. `0x51ff790` emits count,
  20-byte keys and compact values. `0x542d2c0` emits count and keys.
  `0x5826dc0/0x5827e70` traverse 32-byte deque rows with values at
  `+18`. Each option writes one presence byte. Offset names avoid
  inferring business meanings for the status scalars.
* In `0x5960010` the last maximal QC wins before calls at
  `0x5960255/0x5960265`. `0x59615d0` copies each 224-byte timeout to
  stack `+a8`, reads the signer from stack `+128`, stages its own
  `+30` round via stack `+40` and writes it at row `+18`. The signature
  follows at `+20`, stride `0x68`. `0x4dbf950` calls `0x5b2e330`
  and tests the compacted count against 64. The logical map retains the
  last whole row for each address in key order, following the
  [sort and compaction evidence](../RE-008-node115-certificate-long-sort/README.md).
* `0x2e118bc` uses quorum slot `0x64e8780` before the strict one-third
  amplification guard. `0x5960714/0x596072b/0x5960785` check quorum,
  nested QC and parallel rows. The [parallel verifier](../RE-008-tc-parallel-abort-115/README.md)
  reaches `0x5942cc0`. It combines the context pair, TC `+88` and
  the row's own round for tag 2. After `0x5942d50`, failure selects 9
  and success selects `0x2e`, stored at `0x5942d6a`. The Rust error
  address is diagnostic. Native cancellation order is unresolved for
  multiple invalid rows.

### Implementation and comparison

The new `signing.rs` shares the existing vote, block, timeout and peer
encoders. `verification_primitives()` uses a reusable verification-only
context. Wrapper `0x1536a90` reaches compact parse, recovery and
uncompressed serialization via slots `0x64df9d8/0x64df9e0/0x64df9e8`.
Their destinations are `0x632b660/0x632b7b0/0x632b480`. The
[native census](../RE-002-node115-native-libs-wave2-census/census.json)
identifies the recovery body with secp256k1-sys 0.10.0. The Rust binding
0.29.0 is a compatible choice. Exact original Cargo resolution is unknown.
The offline source subset retains upstream files and licenses. Archive
hashes in [packages.tsv](packages.tsv) were checked against local archives
and the native census `secp256k1sys0100-rec` and thin-LTO census `w2b`
locks. [vendor.sha256](vendor.sha256) covers included files. Upstream
custom cfg and GCC string-initializer warnings remain visible.

The timeout input now derives stake lookup from `high_qc.f40`. Built
certificate rows are `TcSignatureEntry` values. The round accumulator
expects admitted, current-round inputs. Tests cover both stake layouts,
strict count quorum, duplicate keys around 64 entries, an independent
second-signer round mutation and admission through a TC-backed block.
The positive flow substitutes a public point at the curve boundary.
A separate published compact signature tests real recovery, recovery
bytes, digest mutations and invalid scalars. [fixtures.py](fixtures.py)
constructs 11 encodings independently using the earlier Python Keccak
oracle. These are static expectations, with no live node transcript.

[writers.rs](writers.rs) extends the
[pinned ABI harness](../RE-008-node115-consensus-bincode-encode-byte-matches/consensus_encode.rs)
in a temporary build. Two fresh directories must yield identical objects.
Flags, symbol names, original relocations, target and source hashes and all
aligned difference offsets are in [records.json](records.json). Comparisons
use whole emitted encoder sections against whole caller-bound unwind
extents. Only 24 four-byte operands of types PLT32, PC32 and GOTPCREL are
masked. All target operands are checked in order, including the overflow
Location and indirect panic slot. Each match has an unmasked mutation
control and a second mutation that passes the mask but fails destination
validation.

| Candidate | VA | Rebuilt / target bytes | Raw equal | Equal outside relocations |
|---|---|---:|---:|---:|
| Peer write | 0x5b5b360 | 175 / 175 | 159 | 159 / 159 |
| Status write | 0x5b561e0 | 311 / 311 | 287 | 287 / 287 |
| Status count | 0x5b56070 | 363 / 363 | 335 | 331 / 331 |
| Snapshot count | 0x5b5c1c0 | 259 / 259 | 237 | 235 / 235 |
| Deque write | 0x5827e70 | 385 / 385 | 118 | 117 / 373 |
| Tree write | 0x51ff790 | 763 / 781 | unequal extents | — |
| Set write | 0x542d2c0 | 703 / 721 | unequal extents | — |
| Signature write | 0x59681d0 | 304 / 354 | unequal extents | — |

## Results and limitations

The four qualifying windows contribute 1,108 bytes with 1,018 raw equal
and 1,012 of 1,012 equal outside relocations. Three unequal extents are
registered separately without aligned credit. The failed deque comparison
is retained in the packet only. A separate concrete-encoder experiment
with the same eight limb writes tried reserving then pushing, extending
a slice, extending an iterator, extending an array, extending a borrowed
array and writing through `Write::write_all`. All six signature candidates
differed in length (369, 301, 286, 314, 301 and 301 bytes respectively).
Only the full generic candidate in the table was selected for the catalogue.
Opaque callees in the comparison ABI remain
open. In particular, identical size stubs coalesce where the target calls
two different bodies at `0x542d860` and `0x5200190`. Data identity,
full helper implementations, final linked call resolution, vtables,
runtime scheduling and whole-ELF identity remain unresolved.

The catalogue now records 253 selected first-party consensus windows
(90,288 bytes). Exact registered bounds intersect the prior
[closure packet](../RE-008-node115-consensus-closure/records.json) at
`0x4d3e1a0` and `0x5a71e20` in each of its overlapping reference sets
(27 business FDEs and 54 Location-referencing FDEs). Neither set establishes
a component denominator. No gate is requested. The next question is which
writer specialization inlines the final recovery byte and capacity check
at `0x59682c7..0x5968332`.
