# RE-007 #3916 · What feeds the three MarginTable Vec writers?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference tree is `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The collector at `0x3d70fd0` matches outside its 16 compiler relocations.
The three table writers are partial. This packet requests no gate.

## Reproduce

From the repository root on Linux x86-64 with Rust 1.95.0
(`59807616e`, LLVM 22.1.2), GNU cc 13.3.0, GNU c++filt 2.42,
Python 3.12.3, Capstone
5.0.6 and pyelftools 0.32, run

```sh
p=research/work-items/RE-007-risk-rmp-115
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -dw -Mintel --start-address=0x3d70fd0 --stop-address=0x3d71414 artifacts/node/115/hl-node
```

Initial export used `--record`. The replay compares fresh output with
[records.json](records.json) and the unmodified Rust [collector.bin](collector.bin).
[offline.log](offline.log) preserves build settings, input hashes, test results,
function bytes, compiler symbols, relocation destinations, all difference offsets
and unwind records. Only reconstructed Rust tests execute. Node input is read statically.

The verifier copies the existing MIT [crate](../../../src/node115-risk-margin-table-serde/)
and its lockfile to each temporary directory. It makes vendored dependency paths
absolute, adds [fixtures.rs](fixtures.rs) under tests and leaves library and binary
sources unchanged. Two builds use separate empty Cargo homes and targets,
offline locked release mode, one job, incremental compilation off, 16 codegen
units, ThinLTO, opt-level 3, overflow checks and the crate's default jemallocator
feature. Rust flags are `-Csymbol-mangling-version=v0 -Csave-temps`.
Comparison uses post-ThinLTO ELF objects from the binary build before the test
build. No linked address or patched body is used in place of compiler output.

The two clean builds must have exactly identical raw symbols and references.
Across different checkout paths, Cargo crate disambiguators, ThinLTO suffixes
and anonymous data hashes can change. Replay compares full `c++filt -s rust -i`
paths including generic arguments and closure indices. Both anonymous labels
retain their ordinal and position and require the original literal or Location
with its exact path relocation. An FDE's +4 CIE back-pointer can vary with
object section order. Each build follows that pointer and checks the CIE and
its personality relocation before comparing all other FDE bytes. The original
raw symbols and offsets remain in the records and log. A same-length Rust type
mutation tests the demangler check.

## Evidence

Every range here is a full `.eh_frame` FDE. Addresses are ELF virtual addresses.
For the collector and writers the file offset is VA minus `0x1000`. Compiler
extents use one defined STT_FUNC occupying its complete text section.

| Pair writer | Table writer | Sequence | Tier writer | Wire drop |
|---|---|---|---|---|
| `0x2290d80` | `0x274e900` | `0x224a250` | `0x274f300` | `0x2782670` |
| `0x41c4830` | `0x38b60e0` | `0x4143450` | `0x38b66d0` | `0x38fbf20` |
| `0x53128d0` | `0x4d71b30` | `0x52d0cb0` | `0x4d724b0` | `0x4dfa0b0` |

Each 320-byte pair writer reads a 32-bit key at +173, calls its unsigned
writer at +183 and its table writer at +209. Each 1,263-byte table writer
calls the same collector at +290 and a distinct 844-byte sequence at +628.
The sequence calls its 690-byte tier writer at +200, +249, +509 and +555.
Each tier references `maintenance_deduction` at +334. The 56-byte wire drop
has two sized frees. The verifier enumerates every direct call and RIP-relative
reference in these four neighbors per row, checks their destinations and
rejects individual redirects. This traces one incoming pair per writer.
Other incoming references were outside the comparison.

The collector occupies `[0x3d70fd0,0x3d71414)`. At +23 the iterator's first
dword is compared with 2. The equal path reads a queue head at +24, length
at +32, capacity at +8 and buffer at +16, wraps the incremented head, then
addresses 40-byte items. It reads the key at item +0, the tier discriminant
at +8, deduction at +24 and leverage byte at +32. The other path calls
`0x39077c0` to advance a consuming tree iterator, reads keys at node +360
with stride 8 and values with stride 32. The first output at `0x3d711a2`
stores two words and a byte at +0/+8/+16. Subsequent rows advance by 24.
The empty queue writes capacity 0, aligned dangling pointer 8 and length 0.
The initial allocation rounds up to at least four rows and checks the
length against `0x0555555555555555` before requesting a 24-byte stride.
The corresponding Rust specialization is `Vec<MarginTierSerde>::from_iter`
over the map closure in `From<MarginTable> for MarginTableSerde`. These
names and types are inferred from the actual compiler symbol, layouts and
byte comparison. An upper bound is absent from the wire row.

The four tree advances bind to `0x39077c0` and the reserve to `0x43bd910`.
Two cleanup references bind to `0x3d8d6c0`. The same object emits this
90-byte iterator drop with the same tree advance and a tail jump through
the sized-free slot. Its 82 non-relocation bytes also agree, corroborating
an existing foundation window without a second registration. Remaining
calls use allocation, sized free, allocation failure, panic-in-cleanup and
unwind slots. The verifier resolves dynamic relocations, including the
unwind PLT stub, and checks the personality reference. The collector's
68-byte LSDA, ten decoded call sites and CFI instructions agree. The object
FDE ends in four extra alignment zeroes. Its length, CIE back-pointer and
section-relative pointers are checked separately from the CFI.

## Implementation and comparison

| VA | Extent | Raw equal | Aligned RELA fields | Equal outside fields |
|---|---:|---:|---:|---:|
| `0x3d70fd0` | 1,092 | 1,031 | 16 | 1,028 / 1,028 |
| `0x274e900` | 1,263 | 1,076 | 24 | 1,074 / 1,167 |
| `0x38b60e0` | 1,263 | 1,089 | 24 | 1,074 / 1,167 |
| `0x4d71b30` | 1,263 | 1,088 | 24 | 1,074 / 1,167 |

The masks use four-byte zero compiler operands with RELA addend −4.
Each is checked against instruction shape, symbol role and concrete destination.
The collector uses PLT32 and GOTPCREL. Writers also use PC32 for the
`collateral_token` key and the BTreeMap source location. Writer objects match
[the existing source body](../RE-007-risk-margin-vec-writer/writer.bin).
The [lower writer analysis](../RE-007-i3916-risk-table-writer-cfg/) checks the
straight-line spans and changed branches. Comparing the three targets to one
another finds only the 26 bound operands. Two compiler frees at +827/+858
correspond to +803/+834 in each target, so those two operands stay outside
the compiler comparison mask. No changed branch is masked.

The description error branches at +524 to +767, and the token error at
+755 to +883. Both compare with 2, put `0x8000000000000000` in the result
and preserve the error payload. The sequence compares its result with
`0x8000000000000004` and on inequality jumps from +651 to +859 to copy all
24 bytes. Success stores that tag at +757. All paths free the description
when its capacity is nonzero and then the tier buffer when allocated.
The target places the tier error after the return at +858. The compiler
places it before cleanup, accounting for the 24-byte shift and the CFI
advance at FDE +56. Each writer's 44-byte LSDA agrees on all seven call sites.
An unwind at collection uses the jump at +1210 to the description
cleanup, while serialization invokes wire drop at +1220. No ordinary Vec
I/O error or unwind was induced in the captured node.

Three library tests and four integration tests cover both map variants,
a wrapped queue, a larger tree, layout offsets, hand-encoded positional and
named bytes, capacities through full length, empty rows, array lengths 15/16,
string lengths 31/32 and integer width transitions. A separate bounded
`Write` sink injects a fault at every byte prefix and verifies propagation,
no retries and no table mutation. This exercises another specialization.
Corruptions include truncated or altered bodies, missing and malformed
relocations, changed compiler fields, target redirects, damaged result tags,
error loads and cleanup branches, and unwind changes.

## Results and limitations

The collector also appears in [the foundation comparison](../RE-001-node115-map-iter-collectors/).
Its existing registration stays with that dependency. This comparison
connects the collector to three particular margin-table writers. The 93
writer differences per FDE remain. This work establishes local call destinations
and exception metadata without proving helper internals, original Rust
source identity, whole-program allocation behavior, reachability under real
state or ELF equivalence. Can the tier error move after the return in a
complete Rust build while preserving both landing pads and all 26 operands?
