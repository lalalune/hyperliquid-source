# RE-008 · Which #115 consensus writer calls and data can be reconstructed?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3` with the local
[signing implementation](../RE-008-node115-consensus-signing/README.md).
All addresses are ELF virtual addresses. Function lengths come from
`.eh_frame` ranges checked against the complete text sections in the
comparison objects. No node or visor execution, keys, network or chain use.

The main result is a functional Rust comparison for 23 writer and helper
sites. Nineteen reproduce the complete target range at its observed layout.
Four still differ in length. A second check traces every recorded relocation
in the 258 selected first-party consensus windows. Neither population is an
inventory of all functions in the component. The identity gate stays open.

## Reproduce

Run from the repository root. Python 3.14.10, Capstone 5.0.7, rustc 1.95.0
(59807616e, LLVM 22.1.2), Cargo 1.95.0, x86_64-unknown-linux-gnu.
The collections build uses the existing locked offline package cache.
Only the independently compiled Rust tests run.

```bash
D=research/work-items/RE-008-node115-consensus-signing-bindings
C=research/work-items/RE-002-node115-collections-monomorph-census
mkdir -p work/re008-close
(cd "$D" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B "$D/verify.py"
python3 -B "$D/references.py"
rustc +1.95.0 --test --edition 2021 -Copt-level=3 -Coverflow-checks=yes \
    "$D/cases.rs" -o work/re008-close/test-cases
work/re008-close/test-cases
CARGO_BUILD_JOBS=3 python3 -B "$C/census.py" --verify --rebuild
RUSTFLAGS="-C save-temps" CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR="$PWD/work/re008-close/deps" \
    cargo +1.95.0 build --manifest-path "$C/harness/Cargo.toml" \
    --release --target x86_64-unknown-linux-gnu --offline --locked
python3 -B "$D/verify.py" --collections-deps work/re008-close/deps/x86_64-unknown-linux-gnu/release/deps
make verify catalogue-check
make reproduce
```

## Evidence

Change types: non-ui

Test results: [Offline command log](validation.txt) includes the failed
checks and follow-up results. The full sequential repository run was
still in progress at capture. Its collections failure was independently
rerun with a fresh build. No hosted CI or full-node equivalence result.

Proof of change: [Prior negative comparisons](../RE-008-node115-consensus-signing/records.json)
are unchanged. The 304-byte signature candidate and the 385-byte deque
candidate with 256 unequal non-relocation bytes are superseded for this
experiment. Each new aligned window contributes its full FDE once.

| New aligned comparison | Start | Length | Raw equal | Equal outside operands |
| --- | --- | ---: | ---: | ---: |
| Signature write | 0x59681d0 | 354 | 318 | 318 / 318 |
| Deque write | 0x5827e70 | 385 | 374 | 373 / 373 |
| Inner deque write | 0x5826dc0 | 385 | 374 | 373 / 373 |
| Deque count | 0x5826c70 | 335 | 321 | 319 / 319 |
| Inner deque count | 0x5826b20 | 335 | 321 | 319 / 319 |
| Compact u32 write | 0x5821f30 | 422 | 407 | 402 / 402 |

Runtime logs: [validation.txt](validation.txt), [records.json](records.json),
[raw source sections](rebuilt.hex) and [observed instructions](operands.tsv).
Offsets into the hex file count decoded bytes. Five windows add 1,794 bytes
to consensus and the shared u32 routine adds 422 bytes to serialization.
The other aligned bodies already had comparisons in the registry.

### Source and relocation proof

[write.rs](write.rs) uses the independent Rust ABI views from the
[encoder](../RE-008-node115-consensus-bincode-encode-byte-matches/README.md)
and signing investigations. It calls real compact, option, address and
collection encoders. The outer domain and variant byte belong to the caller.
Encoding a deque item through its pair implementation preserves the error
propagation of a complete item. The final signature byte follows eight
little-endian compact limb encodings. Two different deque sites per sink
use the same source body. The separate size sinks select the distinct
tree and set callees that coalesced in the earlier comparison.

[verify.py](verify.py) performs two fresh builds and compares every selected
source byte, symbol, relocation and output record. Exact arguments are in
`builds`. The rlib supplies ordinary Rust conventions. The two u64 routines
use the internalized bodies from [the ThinLTO root](roots.rs). The cold-call
inlining threshold of 90 reproduces the signature capacity check. It is a
comparison setting, with no claim about the original command line.
The zero-sized and 1,025-byte reserve roots retain the generic capacity
branches in the 142-byte reserve helper. These are compiler inputs only.

For the nineteen equal-length sites, 5,280 / 5,576 raw bytes and all
5,236 non-relocation bytes agree. Each of 85 four-byte fields is checked
against its object symbol, type and addend. The fixed-layout test writes
`S + A - P` using the hypothesized code, data or GOT address and requires
all bytes to agree. Changing any one addend or destination by one fails
full equality. Opcode changes fail even under the mask. This is a per-site
prediction with observed placements across multiple objects. It does not
establish a single linked image or recover a linker script.

Three 24-byte Location records match including pointer relocations and
literal contents. The count overflow at `0x64b0ef0` is
`z_forks/bincode-fork/src/enc/write.rs` line 78 column 9. The navigation
records at `0x64a3718` and `0x64a2068` refer to the pinned compiler's
`alloc/src/collections/btree/navigate.rs` at 534:47 and 161:36.
The verifier corrupts each relative pointer to check rejection. GOT
slots `0x64df520`, `0x64df830` and `0x64df498` resolve to the observed
overflow, unwrap and allocation error destinations. Their FDE hashes
identify target code without asserting source equivalence.

The [collections build](../RE-002-node115-collections-monomorph-census/README.md)
reproduces both reserve at `0x5963a10` and jemalloc-backed finish_grow
at `0x5963650`. The latter is 233 bytes. The regular writer object alone
produces a different 175-byte growth routine. The retained collections
object independently identifies rallocx, realloc, mallocx and malloc at
offsets 111, 125, 168 and 179. The log gives the slots and destination
VAs. The two allocation windows remain dependency-owned.

### Unequal extents

| Role | Start | Source | Target |
| --- | --- | ---: | ---: |
| Tree write | 0x51ff790 | 763 | 781 |
| Tree count | 0x5200190 | 743 | 761 |
| Set write | 0x542d2c0 | 703 | 721 |
| Set count | 0x542d860 | 658 | 676 |

All four remain uncredited. The target duplicates a leaf descent decision.
The paired traversal follows direct jumps, skips alignment nops, accounts
for reversed unsigned branch polarity and allows the independent zeroing
operation to move across a copy and another zeroing operation before
movzx. The copy must precede clearing its own source. Other instructions
must have identical encodings or the same resolved PC-relative operand
and opcode. Both successors are checked, every non-nop must be visited,
and a branch inversion in each target must fail. The 27 addressed operands
agree across these four functions. The recorded offset pairs allow a
many-to-one correspondence. This comparison does not align unmatched
bytes or prove original compiler settings. [Cases](cases.rs) also check
both sinks against independent fixtures, wrapped storage, ordered trees
with 251 entries, limb boundaries and checked size overflow.

### Registered call and data inventory

[references.py](references.py) authenticates the [258 selected ranges](windows.tsv),
rechecks source bodies and reads each [operand](operands.tsv) both with
Capstone and directly from the signed ELF displacement. Of 92,082 bytes,
82,790 agree raw and 82,214 are outside the 2,467 recorded four-byte fields.
These include 1,039 text references, 487 GOT references, 11 PLT calls,
600 read-only data references and 330 references to relocatable data.

The [559 destinations](targets.tsv) include symbols for memcmp, memcpy
and _Unwind_Resume from dynamic relocations. A 24-byte probe identifies
data at a referenced address without assuming the extent of the data
object. The 26 Location candidates have a relative pointer into read-only
data, a printable path ending in .rs and nonzero coordinates. Other
pointers can include vtables. Their layouts remain unresolved. Reading
a target operand establishes its destination only. An independent source
binding requires additional evidence such as the writer comparisons above.

[300 distinct referenced FDEs](helpers.tsv) total 121,063 bytes. At capture,
46 first-party and 77 dependency ranges had equal-length, relocation-qualified
comparisons. Four had failed extents. The other 173 had no registered
comparison with those complete bounds. This snapshot covers a single step
from registered fields, excludes unrecorded indirect dispatch and does not
attribute all referenced helpers to consensus.

### Verification blockers

The existing collections overlap scan rejected three registered RawVec
helpers also compared by the storage shard packet. That blocked the reserve
rebuild. The census now distinguishes unregistered repeat comparisons
only for the same artifact, exact registered bounds and target digest.
Equal extents require the same source digest. Unequal extents require a
failed comparison. New claims and live registry overlaps still fail.
The test exercises mismatched hashes, false sizes, missing ownership and
a competing ID. No collection body or comparison was changed.

A second catalogue failure came from the unprefixed first-party ABCI
restore entry at `0x564a680`. The registry identifier and two pinned TSV
references now use the required first-party prefix. The existing ABCI
verifier was run before and after. Its byte evidence and counts are unchanged.
A later batch added twelve more ABCI first-party IDs without the required
prefix and changed the live counts. The registry now uses the prefix. For
the three superseded probes, the verifier derives the exact successor ID
from the archived ID. The prior records and their digest are unchanged.
The ABCI verifier produced identical output before and after this update.
The two census totals tests retain exact assertions against measured counts.
Concurrent writes to registry and packet files also caused transient
read and digest failures. The focused tests passed on rereading stable
inputs. The downstream build required the locally cached, lockfile-verified
arrayvec and rust_decimal packages in addition to the consensus paths.

## Remaining question

Which compiler or iterator specialization emits the second leaf descent
test in all four B-tree bodies? All four physical layouts, the remaining
helper sources, complete data and vtable identity, and module-wide
linkage still require independent proof.
