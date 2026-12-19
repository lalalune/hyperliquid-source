# RE-001 #3929 · Referrer rows in the compact fee tracker

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 8601f56194. Static analysis only, no gate requested.

## Evidence

Both full ELF VA ranges have empty attribution in the s3 residual ledger.
RE-004-fees-referrer-row excluded them. Its own two registered functions
are distinct. The chain below rechecks the key and dispatch from #115,
including both branches of the serializer under RE-004-fees-time-writers.

At 0x3c1450c in 0x3c13960 the RIP-relative load names referrer_states
(0x7b9cba, 15 bytes). After selecting r15+0x8d0 at 0x3c1452a, the
call at 0x3c145c5 reaches 0x414f2d0. It dispatches to both row writers.
The borrowed writer passes the s field to 0x4191f60, which reaches
0x3c1f260 directly and 0x3c1f100 via 0x41bcd10. See comparison.json
for the exact edges, symbols, target hex, relocations and frame records.

| Call | Writer (exclusive end) | Vec | Raw | Outside RELA | LSDA |
|---|---|---|---|---|---|
| 0x414f7c4 | 0x3c1f7c0..0x3c1fd7c | owned | 1393/1468 | 1372/1372 | 0x2f7d88 |
| 0x414f8c1 | 0x3c1fd80..0x3c20148 | borrowed | 888/968 | 872/872 | 0x2f7dd4 |

The serializer model omits empty c and s and zero n, b and n_per_bucket.
Borrowed reads the keys from 0x7b9af8, 0x7b9b11, 0x7b9b41, 0x7b9b3b
and 0x7b9de2 in order c,n,s,b,n_per_bucket. Owned embeds the names.
The 80-byte layout and field types are supported by the writer and the
prior decoder/row work. Exact source names remain inferred.

## Implementation and controls

build.sh reuses MIT probes RE-004-fees-referrer-row and
RE-001-i3914-l1-map-eq-and-cmp-wave2. It puts the generic map definition,
iterator and PartialEq in the serializer's module, renaming the private
iterator enum to avoid an alias collision. This is a code generation
experiment. Original module boundaries remain unknown. The unchanged
separate-module control yields the same lengths but a compare with one
and jne in place of compare with zero and je for the s field. Offsets
+444,+445 and +424,+425 are outside every relocation. The new builds
match both instruction pairs, including the serializer flag offsets
+27 and +11. No instruction bytes are patched.

The two release builds agree on each full STT_FUNC, relocation records,
literal contents and unwind bytes. Only numeric .llvm suffixes on local
symbol names are ignored across builds. Both name lists are retained.
All 48 fields are four bytes wide with addend -4. The checker places
observed #115 destination or GOT slot minus four minus field address.
Each placement agrees in full. Each single low-bit change fails placed
equality. Cleanup slot 0x64df4c0 resolves to 0x1680cab and the resume
PLT slot to _Unwind_Resume. CIE personality, FDE pointers, remaining
CFI and both 52-byte exception tables are checked separately.
Rust tests exercise row offsets, all field subsets, map representations,
named and positional encodings and numeric boundaries.

These are placement checks. The linker addresses come from #115. Several
callees have different extents, including PartialEq (834 vs 399), both
collect_seq helpers and drop glue. No credit for callees, the pretty JSON
probe, unrelated copies, global data, vtables or whole-image identity.
Next resolve the 399-byte equality implementation at 0x3d246e0 against
the actual Address/Timed pair instead of a layout representative.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
Rust 1.95.0 (59807616e), LLVM 22.1.2. The locked token-info-writers
workspace supplies dependencies. The build uses 16 CGUs, ThinLTO,
overflow checks, -O, inline thresholds 200 and 120, unswitch threshold
150 and v0 symbols. Only independent tests execute. Use the indicated
names because generated source paths affect LLVM symbol suffixes.

    set -eo pipefail
    p=research/work-items/RE-001-node115-compact-referrer-rows
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" i69left
    bash "$p/build.sh" i69right
    python3 "$p/check.py" i69left i69right | diff -u "$p/offline.log" -
    make verify catalogue-check

For initial registration append --register to the checker command and
run make catalogue. The checker uses vaults_registry_i3925 and fp-fees.
