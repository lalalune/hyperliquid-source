# RE-009 #3910 · Binary archive visitor and checked block conversion

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source snapshot `ff4f64cdc1ce52546e824625647824f2a264e3a4`. Static analysis.
Only newly compiled Rust test harnesses ran.

**Two independent Rust links pass all 63 immediate reference checks.**
[The previous records](../RE-009-i3910-storage-reference-check/)
passed 52. The checker retains those classifications and now accepts
eleven former `other` fields as `code`. Both function ranges
and every relocation offset, kind, delta and #115 destination are unchanged.
[Comparison by field](comparison.tsv) includes both controls and the
[previous reader](../RE-009-i3910-decode-reference/) where applicable.

| #115 FDE, end excluded | Role | Prior | Wide control | Primary | Outside relocations | Object raw | Linked raw |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `0x183e710..0x183eecf` | Binary visitor | 43/47 | 46/47 | 47/47 | 1,795/1,983 | 1,812 | 1,807 |
| `0x41d5d90..0x41d60cc` | Block admission | 9/16 | 15/16 | 16/16 | 764/828 | 770 | 766 |

These are comparisons of existing ranges. They add no inventory bytes,
change no ownership and request no completion gate. Neither linked body
is raw-equal to #115. This comparison reads the target operands and does
not infer absolute placement from independent witnesses.

## What changes the code

The [binary visitor](../RE-009-i3910-archive-bin/) receives a sequence
of single bytes at `0x196958f`. When present, the first byte cannot
supply the EVM enum. Later fields and their cleanup still affect the
machine code. The two calls to `0x188f050` at fields +0x68b and +0x758
now reference a 446-byte block body destructor instead of 366 bytes.
[The conversion](signed.rs) keeps 304-byte signed wire records on input
and collects the 336-byte converted transactions observed in both drop
loops. [Retained map and iterator owners](retain.rs) also keep the
96-byte tree destructor at +0x5c4 and 297-byte map release at +0x728
out of line. The earlier versions measured 418 and 224 bytes.

This uses the [alternate EVM harness](../RE-008-alt-state-type-decoders/harness/evm/)
and its locked Serde 1.0.229 packages, with the
[transparent item release](../RE-009-i3910-archive-bin/item.rs) from
the first visitor experiment. [clock.rs](clock.rs) resolves the unrelated
elapsed-time import. The wide control keeps four additional readers of
`BuildBlockContext`, `HyperEvm`, `Vec<HyperEvm>` and `(EvmState, EvmBlock)`.
Only its +0x8e reference fails. The byte-enum decoder has 150 bytes
against 147 in the primary link and #115. The old model's block-number
and gas checks, partial error type and unset transaction hash cache remain
model assumptions outside this binary rejection path.

[Admission](checked.rs) follows the [shared conversion](../RE-009-i3910-archive-checked/)
and uses the archive crate's wire and signed types. It computes
the Alloy roots and Keccak hash of the RLP-encoded header and keeps the cached
seal. By-value
assembly and resealing keep separate cleanup scopes. The error layout
represents the observed tag 357 and 112-byte storage with alignment 16.
The other error variant determines layout only. The comparison
[Cargo graph](Cargo.toml) uses the archive library sources with Serde
1.0.228, Alloy primitives 1.6.1, consensus 2.1.1, RLP 0.3.16 and trie
0.9.5. It is a comparison profile, separate from the production lockfile.
No original Cargo graph or source-level identity is inferred.

| Admission field | Callee | #115 | Prior bytes | Linked and #115 bytes |
| --- | --- | --- | ---: | ---: |
| +0x17 | wire conversion | `0x176cc20` | 143 | 605 |
| +0x59 | header hash | `0x1426dc0` | 93 | 470 |
| +0xa0 | ommers root | `0x432b940` | 1,582 | 585 |
| +0xb8 | transaction root | `0x43140f0` | 1,582 | 999 |
| +0xe2 | withdrawals root | `0x1439bc0` | 1,582 | 2,712 |
| +0x231, +0x312 | block body drop | `0x4231a30` | 270 | 429 |

The admission control adds an address-taken user of `Header::hash_slow`.
Its transaction root at +0xb8 grows to 1,013 bytes. The 828-byte
admission function still matches outside its fields. Both controls show
why the matching caller alone cannot establish a callee.

## Scope of the comparison

[check.py](check.py) runs the original `refs.windows` on the Linux
post-ThinLTO objects and discards its target-derived `body`. The original
`verify.check` checks every row against the digest-verified #115 image.
[records.json](records.json) contains only the two complete primary records.
[linked.json](linked.json) holds the raw, unplaced compiler bytes and
linked bytes, relocation details, all direct Rust helper records, object and ELF
digests and parsed unwind records. [wide.json](wide.json) keeps the two
alternative roots separate. The archive fields comprise 11 PC32, 20 PLT32
and 16 GOTPCREL. Admission has 3, 8 and 5 respectively. Each covers four
bytes. The sole nonzero operand delta is +16 at admission +0x14a.

[linked.py](linked.py) checks the actual signed displacements and retained
ELF relocations. It resolves local symbols, GOT slots, dynamic imports
and the resume PLT, then checks each linked helper's extent and bytes
outside the compiler fields. The build uses no target body or assignment
table. Parsed range, CIE, personality, CFA, LSDA and call-site data agree
for each primary across the object, executable and #115. The existing
unwind parser resolves link-time pointers and excludes LSDA alignment.
It compares 145 bytes and 23 sites for the visitor, 53 bytes and 8 sites
for admission.

The visitor's three references to `0x641ef90` resolve to the same
38-byte description of the five-element structure. The three vtable
references to `0x641ce90` resolve through +24 to the same 23-byte
formatter at `0x5c4f180`. The five overflow diagnostics use
`serde_core/src/de/value.rs` line 1096, column 17. As in the original
visitor experiment, the vendored serde_core path is remapped to the
observed prefix. Line and column are the source's natural positions.

## Remaining helper differences

[Every directly referenced Rust helper](children.tsv) was checked
at its actual address in the calling executable. The two links yield
26 records for 25 distinct #115 functions because both use
`panic_in_cleanup`. The checker accepts **159/201** helper fields,
84/87 in the visitor link and 75/114 in the admission link. Of the
42 unresolved fields, 32 are `other`, six are `position` and four
are `callees`. Of 26 parsed helper unwind records, 24 match exactly.
Only trailing CFA no-op padding differs at `0x176cc20` and `0x1426dc0`.

- The visitor retains one mismatched map vtable. The body destructor
  calls a 748-byte signed transaction drop twice where #115 uses 330
  bytes at `0x23001a0`. Admission instead calls a 1,052-byte drop
  twice where #115 uses 748 bytes at `0x3d85960`. A matching size
  in a different build cannot satisfy a call in this one.
- Other differences include a 430-byte collector at a 427-byte site,
  reserve and trie helpers, two vtable references, source positions
  and native Keccak symbols. Fifteen withdrawal references use a
  142-byte reserve where `0x1437340` has 127 bytes. Three ommers
  references have the opposite size mismatch against `0x43bd910`.
- The initializer `0x43ccd70` still has `other` at +0x3e.
  The 692-byte `once_cell::imp::initialize_or_wait` at `0x5baafe0`
  contains a TLS GD relocation at +0x22 and a paired PLT32 at +0x2a.
  The object parser masks 16 bytes starting at +0x1e. The classifier saves
  only start offsets and checks each as four bytes. In the additional
  diagnostic, the linked instructions and #115 pass the existing
  x86-64 GD-to-LE relaxation check and all bytes outside the actual
  compiler fields agree. This leaves the original result unchanged.

[The residual table](residuals.tsv) checks all 42 failures separately
without changing the classifier. Of the 25 wrong-size calls, 21 have the
same masked template elsewhere in #115. This includes the exchanged
reserve specializations, with two candidates for the 127-byte body and
35 for the 142-byte body. The 430-byte collector, 239-byte encoder and
two calls to a 1,052-byte signed drop have no match among the same-size
#115 FDEs. A candidate search uses the compiled mask, so it neither
determines the intended target nor establishes identical downstream calls.

The three native symbol failures are different. At `0x633a380` and
`0x633a460`, the 224-byte absorb and 114-byte squeeze routines match
the linked SHA-256 over their full unmodified bodies. The object names
these as external symbols and the checker has no native binding for them.
Five of six position records agree on crate, source suffix, line and
column after accounting for the Cargo cache directory. Header encoding
has a genuine line difference, 452 vs 455. All six remain `position`.

## Two diagnostic checks

[callbacks.py](callbacks.py) follows the two slots in the initializer
vtable at `0x6487df8`. At +24 and +32 the 62-byte FnOnce shim and
65-byte FnMut callback each have one field, a GOT reference to the
same 470-byte hash routine that admission calls. This extends the
[opaque callback probe](../RE-002-node115-dep-vendored-crates-once-cell-proof/)
by checking the actual linked implementation. The call at
`0x5bab069` dispatches +32. The +24 pointer alone does not establish
that the shim runs. [Callback evidence](callbacks.json) includes the
linked text, slot resolutions and unwind programs.

[expectation.py](expectation.py) isolates `0x27270f0` +0x27.
The alternate model writes `a map` where the production
[UniqueMap visitor](../../../src/node115-db/archive-block/wire.rs)
writes `a map or a sequence of tuples`. The #115 vtable
`0x6439758` +24 reaches `0x2772ff0`. Its 25-byte formatter loads that
29-byte string from `0x5f7437`. In an [additional Rust link](map.json),
changing just this message switches +0x27 from `other` to `data`.
All 47 primary classifications and the other 86 visitor
helper classifications remain unchanged. This improves the diagnostic
profile to 85/87. The original 84/87 is retained above.

The original classifier can accept a unique template without checking
its descendants. When multiple copies match, its
[candidate search](../RE-009-node115-storage-4of4-dec24-raw-equal-wave3/deep.py)
can also keep the original set. Fresh builds recompute that search.
Static replay checks the frozen results and linked operands against
#115. Neither check implies transitive equality or whole-image layout.

[The earlier linked reader](../RE-009-i3910-decode-reference/records.json)
at `0x1968f20` still passes 163/172. Its actual binary visitor was 1,685
bytes and its conversion passed 8/16 as a child. The calls at
`0x19693ee` and `0x1969b95` both use GOT slot `0x64e25a8` to reach
`0x41d5d90`. The conversion also has EVM users. The separate results here
cannot be substituted into that reader's link.

## Reproduce

From the repository root with Python 3.12.3, NumPy 2.3.5, pyelftools 0.33,
Capstone 5.0.7 and the pinned artifact, replay without a compiler.

```sh
set -eu
p=research/work-items/RE-009-i3910-checked-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/PINNED.sha256"
python3 -B "$p/check.py" --self-test
python3 -B "$p/callbacks.py" --self-test
python3 -B "$p/expectation.py" --self-test
python3 -B "$p/residuals.py" --self-test
```

The checker pins the canonical SHA-256 of the two earlier records
and the earlier reader and conversion records. It uses the immutable
storage-integration baseline when present, or the original reference
packet at the source revision. This prevents unrelated record updates
from invalidating the comparison.

For a fresh Linux x86-64 rebuild use rustc 1.95.0, LLVM 22.1.2, the
vendored crates, native build tools and an offline Cargo cache containing
the registry packages in [Cargo.lock](Cargo.lock). The output directory
must be new. The script builds both dependency sets and both controls
with release optimization, overflow checks, ThinLTO and retained ELF
relocations. It compares fresh and recorded fingerprints, fields,
classes, constants and helper differences. The cross-build check ignores
Rust function names, including crate hashes, and compares source
locations after removing path prefixes.
Within a build each named function and address must resolve. Build
paths and link addresses may differ between the two runs.

```sh
d=work/checked-reference-115
bash "$p/build.sh" "$d"
python3 -B "$p/callbacks.py" --built "$d" --self-test
python3 -B "$p/residuals.py" --built "$d" --self-test
cmp "$p/residuals.tsv" "$d/evidence/residuals.tsv"
map="--remap-path-prefix=$PWD/src/node-runtime/vendor/serde_core-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core"
bash "$p/link.sh" "$PWD/$d" "$map" map
python3 -B "$p/expectation.py" --built "$d" --self-test
```

[Two clean builds](replicas.json) produced byte-identical primary
records, tables and callback records. After replacing only the four
whole-executable hashes, their linked and control records also match
byte for byte. The initial comparison script failed on child records
without a nested child list. Its corrected traversal passed on the
same fresh objects. A third clean end-to-end build then passed with
the correction. All three builds produced identical primary records,
comparison tables and helper diagnostics. The log retains the earlier
failure and successful replays.

Change type is non-UI. [Offline log](offline.log) records the builds,
[admission tests](../RE-009-i3910-archive-checked/tests.rs) and
[envelope tests](../../../src/node115-db/archive-block/tests/binary_payload.rs).
Eleven accepts and twelve rejections from the pinned #115 interpreter
vectors agree with both the production checked block and the probe.
The tests also cover 18 large-number and corruption cases, record layout,
all three binary markers, every leading byte and truncations.
The original eleven damaged records and 37 additional corruptions
of object, link, unwind and child evidence are rejected. The two
diagnostic checks reject six corruptions each. The residual comparison
rejects three damaged native digests.
