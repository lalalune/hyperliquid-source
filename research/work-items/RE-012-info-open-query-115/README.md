# RE-012 #3921 · How does openOrders validate the DEX and return compact rows?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 5139575bb7. All addresses are ELF VAs, ends exclusive.
Only static analysis and compilation were used.

## Route and observations

The [query map](../RE-015-node115-info-api-query-map/) identifies
openOrders. At 0x297f967 the code in 0x297f8c0 loads table 0x64428e0.
The four qwords in .data.rel.ro are 0, 80, 8 and 0. The two
R_X86_64_RELATIVE entries reference 0x29efbf0 and 0x2979800.
The call at 0x297f987 uses slot +24. The direct calls below connect
that method to the measured body.

| Caller | Sites | Destination |
|---|---|---|
| 0x2979800 | 0x297987c | 0x29cca90 |
| 0x29cca90 | 0x29ccb1b, 0x29cd2bc | 0x2a4ac50 |
| 0x2a4ac50 | 0x2a4ae04, 0x2a4b1fc | 0x297ae90 |

The reader loads three qwords from the start of the request. At
0x297aeac it compares the third with 101 using an unsigned branch.
On rejection it conditionally frees the allocation through 0x64df4a0,
writes the length at output +24 and stores 0x158 at +0. No lookup
occurs. On acceptance it copies 20 bytes from +24 to the stack. The
call to the [shared reader](../RE-012-info-open-orders-115/) at
0x297af05 passes the name pointer and length, the address of that
copy, an all-ones limit and a zero flag.

An output tag other than 0x1a2 copies 112 bytes back unchanged. On
success the key's stack space at rsp+16 is reused for a consuming
iterator with a 168-byte stride. The call to 0x231da00 at 0x297af47
[projects the rows](../RE-012-info-compact-orders-115/) into a new
vector descriptor returned at +8 under tag 0x1a2. Both paths release
the name if allocated. Landing pad 0x297afdf releases it before
resuming through 0x63f0a50.

## Independent model and controls

[rows.rs](rows.rs) models the owned DEX name as a String, the user
key as a 20-byte address and the compact result as a Rust Result.
The inferred maximum is 100 bytes. The other error fields are opaque.
The extra front entry preserves the shared ABI across the two uses.
The exact source types, all error variants and compiler settings
of the original program remain unknown.

[census.py](census.py) follows the compiled call edge and checks the
whole 0x297ae90..0x297affd FDE. Of 365 bytes, 342 agree raw and
365 agree after applying three PLT32 and three GOTPCREL fields.
Only the six four-byte fields are skipped for the uniqueness search,
which finds one match in 83 single-start FDEs of this size. The
final comparison checks every byte using destination or GOT slot
minus four minus field VA. Each of 341 low-bit mutations outside
the fields and six single-byte destination shifts fails.

The unsigned guard accepts lengths 0, 99 and 100 and rejects 101,
102 and the maximum u64 in the static boundary check. Lowering the
limit to 99 preserves all six fields and the length, with one placed
difference at +0x1f. Keeping the address copy alive through conversion
gives 368 bytes. [census.json](census.json) records both negative
objects, the raw and placed comparisons, edges and unwind records.
[bodies.bin](bodies.bin) is the unlinked reader section.

The 32-byte CIE at 0x103d604 agrees after placing the personality
reference to slot 0x64efa28, whose relative addend is 0x5cad7b0.
The 68-byte FDE at 0x115e5b0 agrees after resolving the CIE back
pointer and both PC32 fields. All CFI bytes match. The complete
16-byte LSDA at 0x246b40 agrees including padding. The protected
range [+84,+188) uses +335 as the cleanup and [+188,+365) has no
landing pad.

## Scope and gaps

Only the reader is registered. Seven existing helpers also compare
fully after placement in this build. These are 0x231da00, 0x2775b70,
0x2302070, 0x28287a0, 0x277fc00, 0x230af10 and 0x229afe0. The two
297-byte drops use distinct object symbols, with both child calls in
each targeting 0x230af10. Neither receives further credit.

The joint build produces 406 versus 409 bytes at 0x2b7c4b0 and
345 versus 261 at 0x2f142a0. Separate packets match these functions
under different compilation contexts. The all-DEX collector
0x23477a0 remains 967 versus 1,013 bytes. The per-DEX sketch at
0x2c6f300 covers only 110 versus 1,216 bytes. The full unmatched
sections are retained. The [per-DEX packet](../RE-012-info-dex-orders-115/)
compares that reader in its own build. The all-DEX collector remains open. The callers, allocator internals,
personality implementation and whole component identity remain open.

## Reproduction

From repository root with cached locked dependencies and fresh work
directories, use [build.sh](build.sh) for eight rlib codegen units
and five ThinLTO staticlib units, opt-level 3 and overflow checks.
[offline.log](offline.log) includes the tools, object manifest hashes
and both comparison runs.

```sh
set -eu
p=research/work-items/RE-012-info-open-query-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/rows.rs"
for d in work/i78/J work/i78/K; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c rows.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i78/J/rows.sha256 work/i78/K/rows.sha256
```
