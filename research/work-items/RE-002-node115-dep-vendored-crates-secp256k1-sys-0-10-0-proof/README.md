# RE-002 #3929 · Node #115 secp256k1-sys 0.10.0 callback unwind boundary

Linux x86-64 node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Only this packet changes.
The verifier and log extend the [callback comparison](../RE-002-node115-secp-rust-callbacks/README.md)
to exception metadata. No additional text, gate or ownership credit claimed.

## Findings for integration

The two registered 120-byte bodies each have 23 raw byte differences across
seven object relocations. Their original and linked hashes and all 14 field
equations agree with the earlier report. The following disjoint metadata
ranges had no overlapping data windows in the base catalogue. Addresses are
ELF VAs, ends exclusive.

| C static context 0x64da2c0 | Rust entry | .eh_frame | .gcc_except_table |
|---|---|---|---|
| +0xb8 error | 0x5c4e3c0 | 0x13ca6d0..0x13ca6e8 | 0x3fdc38..0x3fdc48 |
| +0xa8 illegal | 0x5c4e440 | 0x13ca6e8..0x13ca700 | 0x3fdc48..0x3fdc58 |

Both 16-byte language-specific data areas (LSDAs) are raw matches.
Both 24-byte FDEs match 13 bytes each before placement. All 22 differences
are explained by two CIE backlinks and four R_X86_64_PC32 fields. Thus
58/80 bytes agree directly and all 80 satisfy the source and placement
checks. The common 32-byte CIE at 0x103d604 is shared evidence, excluded
from the 80. Its four differing bytes resolve to the unique RELATIVE slot
0x64efa28 for the [std census](../RE-002-node115-std-census/census.json)
rust_eh_personality body at 0x5cad7b0. The verifier checks that body's digest.

Each FDE advances four bytes before setting CFA to rsp+48, consistent
with the 40-byte stack reservation plus return address. Each LSDA protects
[+0x44,+0x70), covering calls at +0x57 and +0x6a to panic_fmt and the
overflow helper (the census also has an alias). The interval ends at ud2.
The negative filter and empty exception specification route a disallowed
unwind to +0x72, a call through 0x64e0588 to panic_cannot_unwind at
0x1680e23. This identifies the exceptional edge across the C ABI boundary
statically. No panic or node execution was attempted.

## Placement and limits

The [vendor inventory](../RE-002-node115-vendor-inventory/README.md) records
src/lib.rs and three coordinates. The [build provenance](../RE-002-build-provenance/README.md)
compiler and linker strings support rustc 1.95.0 and LLD 22.1.2. The replay
uses the inventory-pinned CC0 Rust source and bundled MIT C initializer,
reusing the prior packet's build functions and version assignment. GCC
context relocations identify both entries independently of unwind operands.
Two context templates exist. The version choice relies on the prior
source-location comparison, with both callback hashes rechecked here.

Starting from the [adjacent closure](../RE-001-node115-secp-global-contexts/README.md)
at 0x5c4e240, the verifier takes its CIE and predicts successive FDE
positions from record lengths. Its LSDA header ff ff 01 10 implies a
20-byte extent. From that end, the four aligned source table sizes in
object order predict both callback tables without using their FDE fields.
The first neighboring table agrees with context_create. The second differs
from context_destroy at offsets 5 and 7 (0x30 vs 0x3f, 0x57 vs 0x66).
These are layout hypotheses only. No ownership or retained code is inferred
for either neighbor. The discrepancy remains unexplained. Neither the
complete source tree, local fork status, private behavior, exact flags nor
Cargo graph is established. No target operands are transplanted. The log
includes object bytes, field equations (text types 2 PC32 and 9 GOTPCREL),
target metadata and helper bindings. Corrupting the actual landing-pad
offset and separately the FDE LSDA pointer in memory must fail for each pair.

## Offline replay

Place the [public archive](https://static.crates.io/crates/secp256k1-sys/secp256k1-sys-0.10.0.crate)
in work/probe with its original name. SHA-256
`1433bd67156263443f14d603720b082dd3121779323fce20cba2aa07b874bc1b`.
Tested with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GCC 13.3.0 and
rustc +1.95.0 (59807616e), Linux x86_64. Builds run serially. Rust uses
edition 2021, opt-level 3, one codegen unit, overflow checks, std, alloc,
recovery, vendor path remapping and ThinLTO staticlib. The reused builder
also emits an unused plain object. GCC uses the [C replay](../RE-002-node115-secp-c-link/rebuild.py)
FLAGS plus -U_FORTIFY_SOURCE. The verifier reads the actual ELF unwind
records and requires the existing packets and tools/fde_extents.py.

```sh
make doctor
make verify
p=research/work-items/RE-002-node115-dep-vendored-crates-secp256k1-sys-0-10-0-proof
python3 -B "$p/verify.py" work/probe > work/recheck.log
cmp "$p/offline.log" work/recheck.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```
