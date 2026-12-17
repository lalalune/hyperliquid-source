# RE-001 #3906 · BYTE gas and stack error precedence in two #115 loops

Foundation worker part-foundation-48. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `1b157f6da57ee103d6ebe0dab58b7fa07f735f00`.
Independent MIT code in src/node115-wide-byte-select/lib.rs and tests/dispatch.rs.
The no_std crate has no Cargo dependencies. Its apply and select_byte model
explicit slots and a guarded slice respectively. tests/vectors.rs tests apply
against 50 frozen cases. Neither interface handled a skipped call. dispatch_byte
now composes the slice operation with the caller's fetch and charge.

## Evidence

[Leaf analysis](../RE-001-node115-wide-byte-select/README.md) left the
consumers open. [Table analysis](../RE-011-node115-whole-evm-proof/README.md)
established template copies for other opcodes. The foundation catalogue
already matches all 137 bytes at 0x43352f0 to the revm-interpreter 41.0.0
bitwise byte build. No new registerable body or gate is claimed.

[Raw log](offline.log) records ELF VAs in hex, file offsets for RELA,
actual unwind ranges, raw instructions and hashes. Both R_X86_64_RELATIVE
slots resolve to the leaf. Their offsets from the two memcpy sources
are 0xd0, or 26 eight-byte pointers. The callers copy 0x800 bytes to
the stack. A 16-byte load from 0x7ca7b4 lands at template offset 0x830.
Its little-endian word at +4 is 3. A second memcpy copies 0x862 bytes
including both fields to the object held in r12.

| FDE start | Template | r12 spill and rbx reload via rsp | Fetch | Call | Borrow |
|---|---|---|---|---|---|
| 433e7a0 | 6486c60 | +14b0 | 4340ae0 | 4340b11 | 4340b2c |
| 4345480 | 6485ef8 | +f60 | 4347d00 | 4347d2f | 4347d40 |

The instruction pointer at frame +0x118 advances before both indexed loads.
The second reads a u16 at +0x800+2*opcode. SUB stores the wrapped u64 at
+0x188 even on borrow. JB bypasses CALL and sets AL to 0x20. Otherwise
the same frame goes in RDI. At depth below two the leaf returns AL 0x2c.
Both callers test only AL. The first has additional post-call checks and
the second directly loops on zero. The projection stops at status production.
Gas and opcode names are inferences from the table and handler evidence.

The static check decodes three complete FDEs, walks all 36 leaf instructions
and checks ordinary CFG paths through the caller landmarks with calls assumed
to return. It establishes possible edges and matching stack displacements.
It assumes an unchanged initialized table, standard memcpy and call ABI,
valid disjoint storage and a fetched 0x1a. No path feasibility, exhaustive
alias or intervening helper proof, final gas accounting, binary identity of
this Rust projection, two-build reproducibility or live execution is claimed.
Next determine whether intervening calls can replace the two table fields.

## Offline replay

From the repository root on Linux AMD64 with Python 3.11+, Capstone 5.0.7,
pyelftools 0.32 and Rust 1.95.0, run

```sh
p=research/work-items/RE-001-node115-part-foundation-48-proof
s=src/node115-wide-byte-select
mkdir -p work/f48
make doctor
make verify
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" --check
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/f48/build
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/f48/build --release
python3 -B "$p/verify.py" > work/f48/replay.log
cmp "$p/offline.log" work/f48/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Only the independently compiled probe runs. Its 888 rows cover six gas
values, four depths and 37 indices including 31, 32 and high limbs.
The Python oracle uses the decoded thresholds and status bytes plus a
whole-integer shift. All 128 storage bytes, next IP, raw gas, depth,
status and abstract scratch agree in every row. The log retains the
output digest and four local rejection results. Mutations flip the high
tariff byte and invert each JB to JAE after authentication. The two
consumers share one tariff block. Full integration remains open.
