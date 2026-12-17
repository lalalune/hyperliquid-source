# RE-004 #3913 · Which fields does FeeTracker write for a user?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 44136e308d5be1e946fee541968bcb2b684194fb. Static analysis
only. Two compiled MessagePack functions qualify after relocation. One
pretty JSON comparison fails. No gate change.

## Evidence

ELF virtual addresses, exclusive ends. census.py verifies the digest and
FDE bounds. At 0x56799b2 a RIP-relative LEA names 11 bytes at 0x9290e5
(`user_states`). The key writer at 0x56799c1 calls 0x57cf860. The value
path at 0x56799d0 passes +0xb0 of the enclosing record and the call at
0x56799dd reaches 0x528ece0. This is the FeeTracker attribution from
RE-004-node115-fees-owner-inventory. The direct E8 caller scan with
instruction decoding finds only this latter function for the two row
writers. No indirect or tail-call completeness claim.

| Call site | Row FDE | Rust writer model | Raw equal | Placed |
|---|---|---|---:|---:|
| 0x528f14e | 0x5498990..0x54990da | owned Vec | 1757/1866 | 1866/1866 |
| 0x528f27b | 0x54990e0..0x549961f | borrowed Vec | 1229/1343 | 1343/1343 |

The borrowed function compares byte +0xb of its serializer to choose
map or array header (0x549918e). The owned form uses +0x1b. Both compute
a field count and omit default fields. Owned keys appear inline as
0xa1 and a byte. Borrowed keys reach 0x57cf860 through five references.
These offsets are relative to the record passed in RSI.

| Key | Offset | Observed operations and inferred types |
|---|---:|---|
| r | 196 | Byte presence test, +197 payload and 7 bytes `Address` at 0x935ee7. Model uses an optional 20-byte newtype. |
| F | 0 | Word-sized count input and byte presence test. Pass +8 to 0x5499a20 or 0x549a430, the previously compared DayParent writers. |
| m | 128 | Compare to an empty map twice via 0x4e07520, 32-byte iterator stride, then 0x52da4c0 or 0x52bfd30. |
| l | 192 | Nonzero dword, then 0x53073f0 or 0x53072d0. Consistent with an optional chrono date. |
| T | 160 | Compare twice via 0x4e086d0, 56-byte stride, then 0x52c82b0 or 0x5280260. |

For example, 0x5498b18 tests r13b and 0x549923f checks one byte of the
saved F discriminant. An earlier Option::is_none probe tested all eight
bytes, yielding 1866 and 1344 bytes. Comparing the option with None in
user.rs gives both observed byte tests. This does not identify the
original Rust expression. Array payloads model the map entry strides.
The exact map key types, payload formats, address encoding and field
meanings are unresolved.

## Reproduce

From the repository root on Linux x86-64, Python 3.12 with Capstone 5,
GNU nm, rustc 1.95.0 (59807616e, LLVM 22.1.2). No captured code runs.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-user-row
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The build reuses the locked RE-004-node115-token-info-writers harness
offline, the MIT RE-004-fees-day-pretty daily model and ELF readers,
and RE-001-i3914-l1-map-eq-and-cmp-wave2 for L1Map. No new Cargo graph.
build.sh records both runs, v0 names, the negative build and Rust tests.
It uses -O with overflow checks, ThinLTO, 16 CGUs, inline threshold 200,
cold threshold 120 and loop unswitch threshold 150. These are probe
choices. The two post-LTO object sets must agree on full STT_FUNC bodies,
relocations, referents and unwind records. Regenerate the stored comparison
with `python3 "$p/census.py" --write`. census.json preserves both original
and rebuilt body hashes, full target hex, call edges and fields. bodies.bin
contains the two unlinked functions in table order.

## Comparison and limits

Zero of two MessagePack functions match raw. 2986/3209 raw bytes agree.
Each has 31 four-byte PC32, PLT32 or GOTPCREL fields with addend -4.
The replay resolves symbols by kind, writer and stride, checks keys,
places every field at S - P - 4 and requires complete byte equality.
It checks the panic cleanup GOT RELATIVE target and the _Unwind_Resume
PLT jump and JUMP_SLOT. It resolves FDE CIE, PC and LSDA references
and the CIE personality reference separately. The remaining CIE and CFI
bytes agree, as do both 84-byte exception tables at 0x3ab4ec and 0x3ab540.
Personality and runtime implementation identity remain open.

All 25672 one-bit changes fail placed equality. Compiling lowercase f
instead of F changes the owned immediate at +0x1c4. The borrowed body
stays identical and the data check rejects it. Rust controls cover both
map representations, all 32 field subsets, empty and full counts, named
and positional headers, layout, field order and leap day. These test
the model only. The pretty JSON function at 0x54984e0 from 0x5040550 is
1193 bytes in both images but 174 bytes differ outside object fields,
including the final compound tag load and branch. census.json retains
the full negative comparison. No JSON or copy credit. Candidates at
0x28b6790, 0x3c1c2d0, 0x28b6ee0 and 0x3c1bd60 differ in extent.

Seven already registered helpers agree outside object relocation fields,
including both map drops and date collectors. Their secondary destinations
are recorded as observations only. Callee sizes are listed for every
internal call. Map equality, DayParent, sequence collectors, the address
writer and several borrowed header/string bodies differ in size in this
build. No helper, vtable, whole-image layout or complete component identity
claim. Next resolve the two map payload types from the element calls under
0x52bfd30 and 0x5280260.
