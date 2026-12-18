# RE-001 #3929 · Funding error guard MessagePack writers

ABCI, static Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 6fbce5931b. Can the same Rust fields explain both unassigned S3
writer extents even though their floating-point calls differ?

## Evidence

Addresses are ELF VAs, code file offsets VA − 0x1000. The two existing
ABCI field wrappers load the 21 bytes of `funding_err_dur_guard` at
0x60cd8b and 0x7ba388 respectively. Each tail-jumps to one complete row
writer. Separate callers also pass the shorter key `err_dur_guard`.
This allocation follows the named state field. The type is shared and
exclusive ownership by funding logic cannot be inferred. See also the
[independent slot 11 analysis](../RE-009-node115-rmp-funding-error-guard/README.md).

| FDE, end exclusive | Field tail jump | Second call | Raw equal | Outside RELA |
|---|---|---|---:|---:|
| 0x2d4ede0–0x2d4f0a0 | 0x2ce839c | 0x2d18f6e | 648/704 | 648/648 |
| 0x38dc2c0–0x38dc597 | 0x3d331fc | 0x38b947d | 682/727 | 671/671 |

Named and array paths both have three fields. The double at offset zero
is loaded after the optional key write. Its callee writes marker 0xcb at
0x25e85c9 or 0x419947a. Each time at +8 and +20 is independently present
when its first dword is nonzero. Present values call 0x227e960 or
0x41b0a80, which forward strings to the same writer as the keys. Absent
values write 0xc0 inline for the first and via the nil helper for the last.
The two branches do not omit fields. The first occurrence can return an
allocation error. The nil helpers store 0xc0 at 0x226a454 and 0x4199854.

## Implementation and comparison

[guard.rs](guard.rs) uses a derived Duration(f64) and two optional chrono
NaiveDateTimes. These are inferred types. A bare f64 probe hoisted its load
before the first key and measured 736 and 739 bytes. A serialize_with
forwarder gave the same matching extents as the newtype, so these bytes do
not identify a unique source type. Stock rmp-serde 1.3.0 reproduces the first
writer, including its call to rmp write_f64. Keeping serialize_f64 out of
line in a temporary copy reproduces the second. Two clean builds agree.

[bodies.bin](bodies.bin) holds the two unchanged Rust STT_FUNCs in table
order. [comparison.json](comparison.json) records raw differences, caller
bytes, helper comparisons, object symbols, FDEs and operand destinations.
Both bodies qualify, 1,330/1,431 raw bytes and 1,319/1,319 outside RELA,
zero raw-equal bodies and zero unmatched in the selection. The only masks
per body are eleven four-byte PLT32 calls and three four-byte PC32 literal
references, all with addend −4. All destinations and literal contents are
checked separately. Each one-byte truncation, start shift and individual
low-bit flip across both extents must fail. CFI after the 12-byte FDE
prefix agrees, no LSDA. Replay ignores object CIE distance and compiler
symbol hash suffixes, including anonymous literals, after checking bytes.

Length, nil and reserve helpers and the second string helper match outside
their relocations. The 417-byte write_f64 helper has 398 equal bytes and
still differs outside relocations. The other floating-point helper measures
56 vs 486 bytes. String collection is 325 vs 337, growth 382 vs 233, first
string writer 1,270 vs 1,184. No helper credit. Original flags, downstream
calls, formatting, data and vtables, complete unwind and whole-component
identity remain open. Next isolate the 486-byte float serializer. No gate
change or runtime claim.

## Replay

From repository root on Linux x86-64 with Rust/Cargo 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
The existing RE-006 orderbook-twap-writers lockfile supplies the offline
dependencies. Both builds use four jobs, opt-level 3, checked overflow,
ThinLTO and 16 codegen units. No probe or captured program is executed.

```sh
q=research/work-items/RE-001-node115-residual-funding-guard
(cd "$q" && sha256sum -c MANIFEST.sha256)
for d in work/i14a work/i14b; do
    bash "$q/build.sh" "$d"
    python3 "$q/check.py" "$d"
done
# For registration after review
python3 "$q/check.py" work/i14a --register
make catalogue
make verify catalogue-check
```
