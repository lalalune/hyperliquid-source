# RE-008 #3928 · Pending vote expiry collector 0x3d6e9d0

Staking, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Reference b3010aa2ea. This is the private callee
of 0x3c35fe0 from RE-008-i3928-staking-function-inventory-115. The
[earlier predicate](../RE-008-staking-vote-expiry-4230410/README.md)
matched its own body but left this collector at 1,127 vs 1,021 bytes.

## Observations

At 0x3c360f4, e8 d7 88 13 00 enters [0x3d6e9d0,0x3d6edcd).
The two tree advances at 0x3d6ea73 and 0x3d6ec35 call 0x37c6bf0.
The first result search calls 0x4230410 at 0x3d6eaa3. Later rows
reach 0x35bd510 or 0x45514d0 for lookup, call the two values iterators
0x3c6d3d0 and 0x3c6d260 at 0x3d6eceb and 0x3d6ecfa, then call
0x3d3bb60 at 0x3d6ed05. At 0x3d6ed39, 0x3d6ed3e and 0x3d6ed43 the
code loads EDX=1, ECX=1 and R8D=20 before the reserve call at 0x3d6ed4f.
The order fits one additional element of alignment one and size twenty.

## Implementation and comparison

[census.py](census.py) uses the earlier MIT expiry probe including its
tests, substitutes the compile-only allocator from
RE-008-staking-pending-step-3d6b810 and adds two independently written
[vector users](users.rs). The latter are compilation context only.
The projection collects a key when the unit lookup misses or when
neither set of votes has a timestamp beyond the cutoff. Missing records,
equality, a later vote, signed dates, fractional ties, ring and tree order
and repeated growth are exercised. These are inferred roles.

With a second reserve user over keys, the compiler emits 1,010 bytes.
A byte-vector user yields 1,015. A word-vector user keeps both layout
arguments live and gives the full 1,021-byte STT_FUNC. This does not
identify the original callers or compiler settings. [census.json](census.json)
saves both controls, the raw and placed code, FDE, CIE, LSDA and helper
records. [bodies.bin](bodies.bin) holds the unmodified compiler section.

Two builds agree. 972/1,021 bytes agree raw, 969/969 outside 13 four-byte
PLT32 or GOTPCREL fields. Each field starts at zero with addend -4.
Placement to the recorded call or slot VA matches every byte. CFI and
28 bytes of exception table agree, including the personality binding
through 0x64efa28. The comparator rejects a one-byte shift of each edge,
a shifted start and each of the 1,021 single-byte mutations.

Both lookup helpers and both values iterators match raw with CFI.
The source step wrapper is a five-byte thunk, while its underlying
534-byte B-tree iterator matches 0x37c6bf0 after two PC32 and two
GOTPCREL placements. The object and node point to the same sysroot
navigate.rs source locations at line 534 column 47 and line 161
column 36 (node records 0x646ebd8 and 0x646aa60, path 0x43a956).
The unwrap slot 0x64df830 resolves to 0x1680c10. The iterator CFI
and 16-byte LSDA also match. All five helper extents were already
registered and receive no new credit.

## Evidence

- Change types: non-ui
- Proof of change: [Full comparison](census.json) and [independent compilation context](users.rs).
- Test results: [Offline log](offline.log) covers the two builds, two shorter alternatives, corruption controls and two projection tests.
- Runtime logs: [Static checks and authored Rust tests](offline.log). No captured executable ran.

From the repository root on Linux x86-64, Python 3.12 and pyelftools
0.33. The direct rustc 1.95.0 probe uses edition 2024, four codegen units,
ThinLTO, opt-level 3, overflow checks, PIC, import limit 100, two LLVM
threads and saved object files with linking disabled. Exact argv is in
census.json. No Cargo graph is assumed.

```sh
p=research/work-items/RE-008-staking-expiry-collector-3d6e9d0
python3 -Bu "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3d6e9d0 --stop-address=0x3d6edcd artifacts/node/115/hl-node
```

Regenerate with `python3 -Bu "$p/census.py" --write`. Registration
uses `python3 -B "$p/register.py"` followed by `make catalogue`.

## Remaining gaps

The placement is per function. This compilation emits 689/730 bytes
for the first predicate, 687/80 for the chained scan and 117/142 for
reserve. Their bodies, the extra step thunk, the enclosing caller,
allocator, unwinder and transitive data and vtables remain separate
integration questions. Next isolate the first predicate and chained
scan in distinct codegen units. No component gate or ELF identity claim.
