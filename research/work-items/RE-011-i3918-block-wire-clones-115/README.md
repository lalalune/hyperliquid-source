# RE-011 #3918 | Block and header clones and the MessagePack signature writer

Component evm. Static Linux x86-64 node #115 at `artifacts/node/115/hl-node`.
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Repository base 7f21f18d2f99514a8d8d5c84635931ecb883bada.
Do the serializer callers identify the contents of a cloned block and the
form of a serialized transaction signature?

## Evidence

All addresses are ELF virtual addresses. Ends are exclusive. The selected
incoming calls are decoded from the complete enclosing FDEs. No exhaustive
xref or runtime claim. [census.json](census.json) contains full native text,
each raw difference, all relocation operands and targets, caller instructions,
helper extents, frame records and exception tables. [bodies.bin](bodies.bin)
contains whole compiler text sections in record order. All three rebuilt
symbols occupy their entire section and agree with the corresponding FDE range.

| Function and inferred role | Raw equal | Equal outside fields | Fields | Target / object FDE bytes | LSDA bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x2384b20..0x2384cfa Reth115 block clone | 426/474 | 426/426 | 12 | 80/76 | 56 |
| 0x232a940..0x232ae65 header clone | 1309/1317 | 1309/1309 | 2 | 76/76 | absent |
| 0x3d42f10..0x3d4318f signature writer | 606/639 | 599/599 | 10 | 76/76 | 24 |
| Total | 2341/2430 | 2334/2334 | 24 | | |

At 0x22eb01d and 0x22eb122 the writers in 0x22eb000 and 0x22eb100
call 0x2384b20. This function tests the cell word at +0x300 against 2,
copies the 32 bytes at +0x309 when ready, and clones the 768-byte header
via 0x232a940 at 0x2384b87. The header clone copies the 256-byte region at
+0x100 using memcpy. The call through slot zero of the table at +0x40
receives +0x58 and the pointer and length words at +0x48 and +0x50.
On unwind the outer clone uses table offset +0x20. These accesses support
the logs bloom and extra data assignments in the
[vector layout](../RE-011-evm-block-vectors-3da0cd0/probe.rs).
The concrete vtable implementations remain unresolved.

The two vector calls at 0x2384b96 and 0x2384ba7 consume +0x330 and +0x348.
Their destinations 0x2322710 and 0x2322f80 have 336-byte and 768-byte
elements. At +0x360 the high-bit-only capacity marks absent withdrawals.
The present case allocates and copies a 48-byte stride. The code does
not recover the individual withdrawal fields. The first-party attribution
of the outer clone follows the two local serializer calls and the wrapper's
conversion to a Reth115 wire record. The header clone and the signature
writer are modeled as dependency code. Exact upstream source and crate
ownership remain inferred.

At 0x44f1999 the [signed transaction serializer](../RE-011-evm-reth-inner-44eeea0/)
calls 0x3d42f10 with the signature from offset +0xe0. Writer byte +10 selects
a projection with two copies of the parity in present options, followed by
two 32-byte integers. This goes to 0x432c4f0. In binary mode the tuple
contains the two integers and then one widened parity. When byte +12
equals 2, serialization starts with an empty optional buffer. Otherwise
the direct output path emits 0x93. It first attempts growth with a minimum
of eight bytes and checks remaining capacity again after success.
The two calls to 0x41d2a20 precede 0x41cee40 and 0x41d3f60. Success
from an element writer has the first word (1 << 63) + 4. An error
prevents later elements and finalization. The observed dispatch and layout
agree with the serialization branches in
`src/node115-db/vendor/alloy-primitives-1.7.3/src/signature/sig.rs`
and `serialize_tuple` in `src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs`.
This is a serialization test on synthetic integer words. It performs no
signing or verification.

## Implementation and comparison

The MIT [clone.rs](clone.rs) extends the existing vector layout with a
OnceCell header and body. It preserves an out-of-line header clone and
exposes the valid Vec bound on the nonzero withdrawal stride. Omitting the
bound leaves a redundant capacity check and produces 513 bytes. In this
build both vector destructors match outside their own fields. The vector
clone bodies are 4956/266 and 2226/262 bytes because the element clones
inline. These extents rule out recursive identity of this build.

The independent [sig.rs](sig.rs) uses ruint 1.21.1, rmp 0.8.14 and
rmp-serde 1.3.0 errors. Native size and offset assertions constrain the
Rust ABI on this compiler. The six out-of-line calls have unlinked Rust
adapters of six bytes each. Their target lengths in human, wide, narrow,
finish, growth and reserve order are 745, 387, 384, 489, 233 and 142.
The signature object under comparison is never linked or executed.
A separate ordinary Vec implementation produces 639 bytes with differences
at offsets 502, 505 and 506, outside every field. Its growth and reserve
helpers match the corresponding target functions outside their own
relocations. At 0x3d43106 the target tests byte zero for success. A native
Vec build tests a 32-bit discriminant against one. The matched model uses
an explicit success byte and reads the returned pointer only on success.
The growth helper's full source type is unknown.

[verify.py](verify.py) independently reads the FDE through the header index,
checks its start and range and resolves the CIE and LSDA references.
CFI agrees apart from four extra trailing DW_CFA_nop bytes on the first
target FDE. The personality pointer resolves through 0x64efa28 to
0x5cad7b0. LSDA bytes agree over each compiler table. Direct PLT32 and
GOTPCREL fields are four bytes with addend -4. The verifier requires a
bijection from symbols to destinations per function, checks every signed
displacement, imports for memcpy and _Unwind_Resume, and the GOT bindings
for allocation and panics. Only those object fields are excluded from text
equality. None of the three functions is raw identical.

Before adding these comparisons, [prior.py](prior.py) checked the existing
objects for 0x4212780, 0x4212b50 and 0x4212c50. The first two writers
use the other block clone at 0x430aad0. The reader calls 0x2f35020 and
uses the admission slot 0x64e25a8. All three extents and 44 disjoint
object fields agree with a fresh decode. Equal positions total 1331/1487
raw and 1311/1311 outside fields. No new coverage for those functions.

### The two vector calls and the signed transaction dispatch

[The element variants](elements.rs) give the out-of-line methods their
own codegen boundaries. One codegen unit emits complete, matching header
and transaction clone bodies and both complete vector bodies. The outer
clone in that configuration is 500/474 bytes. Two units give the matched
474-byte parent with both matching vectors but a 1320/1317-byte header.
[The verifier](elements.py) starts with the block's actual vector symbols,
resolves both object sections at each edge, then follows the two calls at
0x2322781 and 0x2322ff1. The first reaches 0x22b38a0 and the second
reaches 0x232a940. The two-unit build is an independent control.
No section is patched or spliced between these builds.

The transaction branch computes its index from the leading tag, uses
signed offsets at 0x5e93b0 and advances to the payload at +16. The
five table relocations all name the transaction clone's text section.
Each addend less its own entry offset resolves to the matching label.

| Tag and payload | Target branch | Call | Target | Raw equal | Outside fields |
| --- | --- | --- | --- | ---: | ---: |
| Dispatch | 0x22b38a0 | 0x2322781 | 0x22b38a0 | 555/620 | 548/548 |
| 0 Legacy | 0x22b38c9 | 0x22b38cd | 0x2330df0 | 577/621 | 577/577 |
| 1 EIP-2930 | 0x22b3a64 | 0x22b3a68 | 0x2330b30 | 647/703 | 647/647 |
| 2 EIP-1559 | 0x22b38fa | 0x22b38fe | 0x2330840 | 695/751 | 695/695 |
| 3 EIP-4844 payload | 0x22b3917 | 0x22b3922 | 0x2331060 | 489/525 | 489/489 |
| 4 EIP-7702 | 0x22b38dd | 0x22b38e1 | 0x2330450 | 925/997 | 925/925 |

Only tag 3 keeps the signature and cache copy inside the dispatch body.
Its separate payload clone was already registered. The remaining four
branches call signed payload clones. All five include or call the same
OnceLock initialization at 0x22f38ea. The four non-Legacy payloads call
0x23229b0 for the access list. The model tests all five tags with empty
and populated caches, checks independent storage for nested access lists,
blob hash vectors and authorization lists, then observes the copied
signature words. Invalid tag behavior is outside the Rust enum domain.

[elements.json](elements.json) holds 21 complete comparisons reached
from the two vector operands, including supporting comparisons of
previously registered functions. [element-bodies.bin](element-bodies.bin)
holds the entire compiler text for these functions. The 21 comparisons
agree at 7398/7957 raw positions and 7389/7389 positions outside 142
four-byte PLT32, GOTPCREL and PC32 fields with addend -4. All five
table entries, two panic messages, five Location records, their paths
and both callback references in the 0x642d500 vtable are checked. The
callback bodies share native bytes. Their slot numbers distinguish the
shim at +24 and call_once_force closure at +32. One object access-list
drop maps to identical code at 0x2309730 and 0x23111e0 in different
callers. Per-function symbol bindings are bijective. A global one-to-one
link is unresolved. The next signed transaction destructor at 0x23001a0
is 748/330 bytes. The model does not establish that destructor.

## Reproduce

Run from the repository root on x86-64 Linux with Rust 1.95.0
(LLVM 22.1.2), Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
The locked [decoder harness](../RE-011-node115-evm-json-readers/harness/)
is copied to the temporary directory. The script redirects vendored
dependencies to the checkout and selects the existing serde_json 1.0.152
in place of 1.0.154 in the scratch manifests and lock. Release optimization,
overflow checks, ThinLTO, 16 codegen units, no incremental compilation.
The dependency build is offline. Only independent tests execute.

```sh
D=research/work-items/RE-011-i3918-block-wire-clones-115
(cd "$D" && sha256sum -c MANIFEST.sha256)
W=$(mktemp -d work/block-wire.XXXXXX)
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 -Vv
cargo +1.95.0 -V
for i in clean1 clean2; do
  bash "$D/build.sh" "$W/$i" 2>"$W/$i.cargo"
  python3 -B "$D/verify.py" "$W/$i"
  bash "$D/elements.sh" "$W/$i"
  python3 -B "$D/elements.py" "$W/$i"
done
```

For the element experiment the sysroot source prefix is remapped to
`/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860`. A prior run with
the machine-specific rustlib source directory had mismatched panic
path lengths. The single-unit build uses save-temps and a no-op linker
to retain the post-ThinLTO object. [elements.log](elements.log) records
283 rejected target mutations and 226 rejected body or field mutations
per run, including all five jump-table cells.

Two independent builds reproduce all four saved comparison files. [offline.log](offline.log)
records each comparison and the tests. The clone tests cover both cell states
and absent, empty and populated withdrawals. They check independent storage
and observe clone and drop dispatch. The writer tests record ordering, both
parity values, all three buffer modes, spare capacity, allocation failure
and element failure. Each build rejects 42 target mutations and 39 source
and mask controls, plus corruptions of the prior windows.

## Results and limitations

The eight proposed functions total 5740/6122 raw and 5726/5726 outside
99 fields. They comprise one 474-byte first-party proposal and seven
dependency proposals. The five new signed-transaction comparisons
contribute 3399/3692 raw and 3392/3392 outside fields. All other
comparisons of the vector call tree contribute zero additional bytes.
No gate change requested. Symbol binding and complete instruction bytes do
not establish transitive code, linked addresses, allocator behavior, ABI
stability or whole-node identity. The next question is whether the outer
clone can reproduce both vector bodies and the header in a single build.
