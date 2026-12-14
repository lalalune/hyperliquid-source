# RE-008 · Which helpers and data back the selected consensus references?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local
[signing bindings](../RE-008-node115-consensus-signing-bindings/README.md).
Addresses are ELF VAs. All function comparisons use a complete target
`.eh_frame` FDE and an entire Rust object function section. Analysis was
static. Only independent Rust tests and offline build tools ran.

## Reproduce

From the repository root with Python 3.14.10, Capstone 5.0.7, Rust and
Cargo 1.95.0 (LLVM 22.1.2), GNU ar and the x86_64-unknown-linux-gnu sysroot.
The scripts use new temporary output directories below work/. Cargo builds
are offline and locked, with path dependencies and an empty Cargo home.
The separate integer comparison uses a previously cached itoa 1.0.11
archive from ~/.cargo/registry/cache or the path supplied to --archive.

```bash
E=research/work-items/RE-008-node115-consensus-referenced-helpers
D=research/work-items/RE-008-node115-consensus-signing-bindings
mkdir -p work/re008-next
(cd "$E" && sha256sum --quiet -c MANIFEST.sha256)
sha256sum --quiet -c "$E/vendor.sha256"
python3 -B "$D/references.py"
python3 -B "$D/verify.py"
python3 -B "$E/verify_helpers.py"
python3 -B "$E/verify_format.py"
python3 -B "$E/verify_data.py"
python3 -B "$E/verify_integer.py"
CARGO_TARGET_DIR="$PWD/work/re008-next/fields" cargo +1.95.0 test \
  --release --offline --locked --lib --manifest-path "$E/Cargo.toml"
rustc +1.95.0 --edition=2021 --test -Copt-level=3 -Coverflow-checks=yes \
  -Ccodegen-units=1 "$E/format.rs" -o work/re008-next/fmt-case
work/re008-next/fmt-case
CARGO_HOME="$(mktemp -d "$PWD/work/re008-next/cargo.XXXXXX")" CARGO_BUILD_JOBS=3 \
  cargo +1.95.0 check --offline --locked --manifest-path src/hl-node/Cargo.toml
TMPDIR=/dev/shm python3 -m unittest tests.test_node115_consensus_crate_map \
  tests.test_node115_hotstuff_vote_and_qc tests.test_node115_staking_crate_map \
  tests.test_node115_staking_delegation \
  tests.test_first_party_byte_census_115 tests.test_node115_catalogue \
  tests.test_collections_monomorph_census_115 tests.test_hl_node_workspace_115
make verify catalogue-check
make reproduce
```

## Evidence

Change types: non-ui

Test results: [Offline checks](validation.txt) include the original failures
seen in the sequential repository run, the focused reruns and the compiled
tests. At the file 942 checkpoint of the 1,793-file sequential run, 62 test
files had failed. All 62 passed in separate reruns. Five were covered
by the 42 focused tests, and the LU miss test passed in the shared
checkout after the prior corpus again authenticated. For the other 56,
I used a clean local checkout of the base commit, its matching #115
LFS binary, and private temporary directories. The original tests inspect
Git status or reuse fixed temporary paths. Some earlier runs also hit a
transient prior record mismatch. The tests and corresponding verifier
scripts were compared byte for byte with the shared checkout before
running them. The clean-checkout results cover those files only. The full
suite was still in progress at capture.
No hosted CI, captured executable, chain, private key or network activity.

Proof of change: [Updated helper inventory](inventory.tsv) preserves
every prior FDE start, length, target digest and referring instruction PC.
The [original snapshot](../RE-008-node115-consensus-signing-bindings/helpers.tsv)
is unchanged. The 258 consensus callers have 2,467 recorded operands.
Only the 300 distinct referenced FDEs form the denominator below.

| Direct FDE comparison | Count | Target bytes |
| --- | ---: | ---: |
| Previously qualified first-party | 46 | 14,605 |
| Previously qualified dependency | 77 | 17,409 |
| Newly qualified JSON and subtraction | 96 | 32,713 |
| Newly qualified formatting and allocation | 6 | 622 |
| Unequal B-tree extents | 4 | 2,939 |
| No comparison in this set | 71 | 52,775 |
| Total | 300 | 121,063 |

225 of those 300 FDEs now have equal-length relocation-qualified comparisons,
covering 65,349 bytes. Three additional callees at 0x5bb77d0, 0x5bb78a0
and 0x5c827a0 contribute 86 bytes outside this denominator. Two decimal
formatters supply a further 644 bytes outside the denominator. In all,
107 disjoint dependency comparisons add 34,065 bytes to the registry. Generic formatting,
allocation and serialization adapters receive no first-party consensus credit.

Runtime logs: [validation.txt](validation.txt), [writer comparison](records.json),
[writer objects](bodies.bin), [format comparison](format.json),
[format objects](format.bin), [integer comparison](integer.json),
[integer object](integer.bin) and [relocatable data](data.json). Binary files
contain deduplicated unlinked source function sections indexed by byte offset.
The pinned artifact supplies the comparison bytes at the recorded ranges.

## Implementation and comparison

[fields.rs](fields.rs) uses real serde 1.0.229 and serde_json 1.0.154
implementations with independently authored collection and field views.
The 91 array field writers dispatch over a two-slice deque or ordered tree.
The 15 observed strides range from zero to 304 bytes. The instantiations
supply representative layouts. The names and semantics of individual key
and value types remain unknown. Four more writers emit null. Tests cover
a wrapped deque, ordering, empty trees and zero-sized entries.

[verify_helpers.py](verify_helpers.py) compares two clean builds with
opt-level 3, checked overflow, one codegen unit, PIE, and the serde_json
source path remapped to the path in the artifact. Nine matches for strides
0, 12 and 72 use an additional LLVM default O3 pipeline. The other 86 use
the regular release pipeline. These are comparison settings. The original
compiler invocation is unknown. The subtraction panic body at 0x1681e40
comes from the Rust 1.95.0 libcore object. The 96 targets have 211 caller
references, 30,559/32,713 raw bytes equal and 30,425/30,425 non-operand
bytes equal. The 572 fields include 95 key and 99 reserve calls verified
against registered Rust bodies. For the 91 collection calls the destination
comes from the observed displacement. Each callee is an FDE with the array
delimiters 0x5b and 0x5d. The nested item serializers remain unverified.
The three panic Locations, corresponding unreachable strings, subtraction
text, GOT slots and dynamic relative relocations are checked separately.

[format.rs](format.rs) and [verify_format.py](verify_format.py) compare
independent PIC and ThinLTO builds and the pinned liballoc and libstd
objects. Nine bodies agree on 626/708 raw bytes and 620/620 non-operand
bytes, with 22 fields. The decimal formatter imports its two-digit table,
hex alphabets and prefix from the ThinLTO core object. The 20-byte and
32-byte adapters use the literal alternate lower-hex template. The
downstream byte loops supply width evidence only. The nine-byte message
wrapper targets the separately reconstructed MsgKind formatter 0x581fd50.
The two 19-byte allocation functions share unlinked bytes. Their symbols
and distinct GOT bindings establish the chain from 0x141e251 through
0x5c827a0 to rust_oom at 0x5c9af00.

[integer.rs](integer.rs) exercises the cached itoa 1.0.11 source. The
archive SHA-256 is 49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b.
[verify_integer.py](verify_integer.py) builds the upstream source twice
and selects the u64 Sealed::write function by its symbol. A single
inlined wrapper was insufficient. Its comparison and branch differed at
offsets 277 and 278. With multiple real callers the separately emitted
322-byte function matches both 0x2e06970 and 0x54282a0. There are 588/644
raw bytes equal and 588/588 outside the fourteen RELA fields. Each
formatter uses a 200-byte decimal digit table, an itoa source Location at
224:1, and the add and subtract overflow slots. The four callers at
0x25b0f10, 0x5068480, 0x25b8c60 and 0x50783d0 remain unmatched. Their
relative call operands identify the two formatter targets.

The code verifiers mask only four-byte ELF RELA fields of types PC32, PLT32
or GOTPCREL with addend -4. They evaluate S + A - P using the observed
placement and require whole-body equality. A changed opcode must fail the
masked check. Flipping a displacement bit must survive masking and fail
fixed-position equality. This tests the bindings at the given layout.
It does not recover an independent link or prove one build emits every body.

### Relocatable data

[data.rs](data.rs) and [verify_data.py](verify_data.py) account for all
330 recorded references to 69 distinct .data.rel.ro addresses. Two clean
builds reproduce 15 static records containing 42 strings including the
RetiredSigner expectation, vote and proposal variants, and field lists.
For each list the caller's count instruction bounds the object. The SLOT
group includes maxGas as its third entry. The three matching locations of
each group are recorded individually. Source R_X86_64_64 relocations are
resolved to their text and compared to target R_X86_64_RELATIVE pointers.

The same build reproduces 22 of 26 panic records with source paths,
lengths, lines and columns. The earlier writer packet independently
verified 0x64b0ef0. Validator stakes at 0x649cd58 and 0x649cd70 and
heartbeat tracking at 0x64b8cf0 remain target observations. The 28
candidate vtable prefixes have 36 code pointers into 33 distinct FDEs.
The evidence records size, alignment, drop slots, method targets and
hashes. It leaves complete trait identities and table extents open.
Changing a string pointer, a Location path pointer or a method pointer
is rejected. The original 193 separate .rodata probes still include
unresolved object boundaries.

### Downstream verification blocker

The locked build of the hl-node consumer of the consensus crate failed
from an empty cache. Its action-dispatch dependency still resolved
rust_decimal and arrayvec from the registry. The two Cargo patches use
the exact versions and checksums from that lockfile. Every extracted file
was compared with its cached archive and listed in [vendor.sha256](vendor.sha256).
The packages retain upstream licenses. Only these two registry entries
were converted to paths for this fix. The offline check now passes with
upstream warnings. A concurrent DB
packet digest update and stale census totals were rechecked on stable inputs.

The consensus map and HotStuff checks created verify.py bytecode in the
evidence directories they check for cleanliness. The same issue reproduced
in the staking map and delegation checks. The four tests now suppress cache
writes only during their import, and still reject existing caches. The
42-test run used default Python bytecode settings with the stale generated
caches moved to work/. The collection census also blocked replay of the
reserve helpers because the independent ABCI filter comparison at 0x3d65110
uses source_length for its 123-byte source section. The target and source
hashes match the existing registered comparison. The census accepts that
spelling with the same exact-owner checks and rejects dual size fields,
mismatched hashes and conflicting claims. All 3,536 comparisons passed.

## Limits

No milestone or binary-identity gate is requested. The four earlier tree
and set comparisons still differ by 18 bytes each even though they pass
the separate control-flow check. The full module denominator, unresolved
direct and indirect calls, remaining data and whole-ELF linkage are open.
Which specialization emits the duplicated leaf test, and which nested
serializers implement the 91 observed sequence destinations?
