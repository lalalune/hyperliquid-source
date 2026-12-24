# RE-011 #3922 · Block selector dispatch placement on #115

Worker part-evm-rpc-02, evm-rpc. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `9db3ecb8aeb997a60d0e196669550811521923cf`. Static ELF analysis only.

## Question and inputs

Can the assigned Rust parser predict the one unresolved PC32 field of
`node115-thinlto-143e0e0` without reading its target displacement?
The registered reader-variant data row already checks the 24-byte table
at its known location. This proof finds that placement from scratch
using only the FDE start, fresh compiler case offsets and .rodata.
No seed candidates. The external-slots-link record 3 has 577/581 equal
bytes. The separate lowercase window has 3197/3233 with nine fields open.

The only Rust unit in src/node115-block-number-text is src/lib.rs.
NumberSelector carries a mode and optional u64. ParseError separates
unrecognized, empty, invalid and overflowing input. parse_number_text
lowercases decoded input before name selection or checked radix-16
accumulation. Cargo.lock lists only this package. The fresh optimized
object uses alloc lowercase and Rust deallocation. Its 448-byte body
differs from the 581-byte Alloy section in register allocation, error
representation and numeric path. Only the switch geometry is reused.
No Rust changes, target execution, registry edits or gate claims.

## Observations and inference

The instruction at 0x26e9e42 in FDE 0x26e9e00 calls through 0x64dfae0.
In its callee 0x143e0e0, the call through 0x64df650 reaches 0x141cc40.
The unsigned guard on length minus four admits lengths 4 through 9.
The six fresh R_X86_64_PC32 cells give destination offsets A minus cell
offset of 55, 77, 114, 85, 142 and 167. Both CFGs have instructions
at all six offsets. Length five returns to the common prefix check,
also reached by the out-of-range branch. Other entries correspond to
safe, latest, pending, earliest and finalized in length order.

For every four-byte aligned B in .rodata, require all six signed words
to equal F + case_offset - B. Exactly one B survives, 0x459da4.
Flipping bit zero of the final cell in a copy leaves zero matches.
This control caught a word-index versus byte-index error during development.
The search uses no target code or registered table VA. The VA was known
from earlier evidence, so this is a disjoint derivation after inspection.

Use the original RE-002-node115-thinlto-std-vendor-census record 12
(alloy-eips, licenses and build provenance there) and its unlinked
bodies.bin section. Validate its two external names against
RE-002-node115-thinlto-external-slots-link and resolve using those prior
bindings plus ELF relative relocations. The allocator is sdallocx at
0x635de30. Evaluate all three RELA expressions S+A-P, using B for the
local symbol. The LEA field at +42 predicts 96bc01ff. The full result
matches all 581 bytes with no masks. No instructions or operands are
taken from target text to construct the result.

Coordinator candidate for the existing foundation / vendored-crates
row above is linked.hex (hex encoding, offset 0, length 581, no remaining
relocations, decoded SHA-256
`4487584116fc64a48723b59d84d9fd9206a48c6651c17cea91ce1e7ccf14c359`).
Four additional equal bytes, zero new covered bytes. This does not
identify a unique Alloy version, prove helper identity, unwind equivalence,
JSON decoding, BlockId hash routing or a full build.

## Replay from repository root

```sh
p=research/work-items/RE-011-node115-part-evm-rpc-02-proof
mkdir -p work
python3 -B "$p/verify.py" > work/replay02
cmp work/replay02 "$p/offline.log"
cargo +1.95.0 test --locked --offline --release -j2 --manifest-path src/node115-block-number-text/Cargo.toml --target-dir work/block02/build -- --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

offline.log contains compiler hex, ELF relocation tuples (offset, type,
symbol, addend), helper edges and comparison. rust.log captures test
stdout with trailing blank line removed. All four tests passed including
overflow precedence and the 66-byte parser boundary. make doctor passed.
make verify stopped in verify_packets on an unrelated pre-existing
digest mismatch for ../../../src/exchange/src/perp_trade_limits.rs.
