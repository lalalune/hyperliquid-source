# RE-002 #3929 · Transfer argument binding in the #115 row filter

Component `vendored-crates`, candidate `alloy-sol-macro`. Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `acfbcad1c2be4fd8e89034cbe6b57f96a8541a33`. Addresses are ELF
virtual addresses before load bias.

## Evidence

Change types: non-ui

Proof of change: [The collector](../RE-011-node115-evm-row-collectors/README.md)
left its 112-byte filter result opaque. [The encoder](../RE-002-i11389-erc20-transfer-encode/README.md)
identified a transfer call at 0x4353e61. Following both incoming branches
now identifies which address enters calldata and which stays in the row.

Test results: [offline.log](offline.log) records the static replay. Four
raw FDE ranges decode completely and match their SHA-256 values without
masks. The verifier reads the FDE headers from .eh_frame and the bodies
from .text directly. It checks the two call chains and propagates byte
origins through the post-subtraction copies. Earlier operand assignments
and branch interpretation below are manual readings of the logged instructions.
No catalogue differences or reconstructed object bytes are used.

Runtime logs: [probe.log](probe.log) records only the independent native
Rust fixture. No captured executable ran.

## Observations

The calls at 0x3d6bce9 and 0x3d6bef7 both select 0x4353990 and compare
the first result word with 1 << 63. In that filter, define three 20-byte
slices from the input copies before the first lookup.

| Label | Origin | Saved at RSP + |
|---|---|---|
| A | indexed 0x158-byte record +0x12d, following byte test at +0x12c | 0x90 |
| B | entry RCX +0x70 | 0x120 |
| C | entry RCX +0x84 | 0x140 |

Y is the second 0x4345480 result payload saved at RSP+0xb0. Q is the
32-byte result at RSP+0x160 after the indirect call at 0x4353c51,
duplicated at +0xe0. The comparison subtracts Y from Q across four
little-endian limbs. SBB into R8D followed by OR 1 yields 0xff on borrow
and 1 otherwise. The OR reduction of all four difference limbs selects
zero via CMOVE on equality. The equal edge at 0x4353ccb writes the skip
sentinel via 0x4353d97 and 0x4353d7e.

| Condition | 0x43be060 call and difference D | Recipient | Output +0x40 | Output +0x54 |
|---|---|---|---|---|
| Q > Y | 0x4353cf6, Q minus Y | B | A | C |
| Q < Y | 0x4353db7, Y minus Q | A | B | C |

Both calls test the borrow byte at RSP+0x50. On success the code saves
D at +0xa before reusing the subtraction result area. The greater arm
sets RCX to +0x100 and RDX to +0x1a0. The less arm reverses them.
At 0x4353e09 the common code copies A through RDX and B through RCX.
It places +0x100 at argument offset 32 and D at offset 0. RSI points
to this argument at +0x30 and RDI points to the result via R13.

At 0x432bb90 the encoder reads offsets 32..52 for the left-padded
address and offsets 0..32 for the reversed integer. The 68-byte wire
order is selector `a9059cbb`, twelve zero bytes, recipient, big-endian D.
The returned vector header occupies output +0..24. Following it are
200000 as a u64 at +0x18, 32 zero bytes at +0x20, the two fields above
and byte 3 at +0x68. Bytes +0x69..0x70 are unclassified. All ranges
are half-open.

Corruption control: changing just the displacement byte at 0x4353e3f
from 00 to 20 in a private copy reads B instead of the staged recipient
for its first 16 bytes. The greater arm still passes. The less arm fails
on exactly argument bytes 32..48, with the output suffix unchanged.

## Source comparison and limits

The independent precompile's Cargo.lock resolves the 1.7.3 requirement
of alloy-sol-types to alloy-sol-macro 1.8.1 via its path patch. See
`src/node115-l1-block-number-precompile/vendor/alloy-sol-macro-1.8.1/Cargo.toml`
(MIT OR Apache-2.0, proc-macro). Its src/lib.rs delegates Solidity files
to the expander. The expander's src/expand/function.rs emits SolCall,
including SELECTOR and tokenize. The sol-types default abi_encode
prepends SELECTOR. The probe checks this combination with distinct byte
patterns and reports the native Rust field offsets separately from wire order.

The target supports the same input layout and encoding. This does not
identify the original macro, its version, the source declaration, return
type or a unique selector preimage. Rust layout can change between builds.
The address roles are inferred from the transfer interpretation. The
business meaning of the other fields, upstream arithmetic and complete
filter behavior remain open. Next trace the +0x40 and +0x54 reads in the
row consumer. No gate or byte coverage change.

## Replay

From repository root, Python 3.12.14, pyelftools 0.33 and Capstone 5.0.7
(x86-64 Intel syntax, detail enabled). The static replay needs no build.

```sh
p=research/work-items/RE-002-node115-local23-alloy-sol-macro-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Native source check on macOS arm64 with rustc 1.95.0 (59807616e).
Use a fresh target directory for the two rlib globs. Only the fixture is run.

```sh
p=research/work-items/RE-002-node115-local23-alloy-sol-macro-proof
CARGO_TARGET_DIR="$PWD/work/build" cargo +1.95.0 build --manifest-path src/node115-l1-block-number-precompile/Cargo.toml --lib --offline --locked -j1
d=work/build/debug/deps
rustc +1.95.0 --edition=2021 "$p/probe.rs" -L dependency="$d" \
  --extern alloy_primitives="$(echo "$d"/liballoy_primitives-*.rlib)" \
  --extern alloy_sol_types="$(echo "$d"/liballoy_sol_types-*.rlib)" \
  -o work/transfer-probe
work/transfer-probe >work/native-recheck
diff -u "$p/probe.log" work/native-recheck
```

The static check compares the fixture log with a projection using the
encoder's address and limb loads, BSWAP registers, word stores and final
16-byte copies. It assumes the successful allocation path and the observed
zero padding. It compares wire bytes only, without linking the fixture into
the node or asserting machine-code equivalence.

The locked build completed with upstream warnings. The fixture reported
size 56, quantity offset 0 and recipient offset 32. All 68 projected bytes
matched. Only the 52 input bytes read by the encoder are established for
the target. The fixture size does not establish target tail padding.
