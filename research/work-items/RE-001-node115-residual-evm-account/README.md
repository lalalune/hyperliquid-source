# RE-001 #3929 | Compact account MessagePack writer at 0x38c3e70

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Empty-attribution S3 FDE 0xe33934, [0x38c3e70,0x38c40e7), source base
23bcf665fa. Which fields contribute to the length and payload?

## Observed

The FDE starting at 0x3d49a60 has calls at 0x3d49e4c and 0x3d49f71.
Both pass r12 in rsi and rsp+0xa8 in rdx. The dwords at rsp+0xb0 are
0x400 and 0x1000400. The callee tests byte +11 of this serializer and
chooses write_array_len (0x3d50270) or write_map_len (0x3d4f6d0).
Each length includes one count for each of the following conditions.
Named mode also emits the indicated single byte via 0x41c6110.

| Key and VA | Non-default condition | Payload helper |
| --- | --- | --- |
| b 0x7a03fb | 32 bytes at +0 differ from zero | 0x43c43a0 |
| n 0x7a0454 | qword at +64 differs from zero | 0x3d517e0 |
| c 0x7a145c | 32 bytes at +32 differ from the empty hash | 0x3d3fa20 |

The first pass compares the hash halves with the 16 bytes at 0x4537f0
and 0x452020. Their concatenation equals the Ethereum empty code hash
`c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`.
The second pass repeats the predicates while emitting the fields.
The two vector comparisons at 0x38c3ed3 and 0x38c3edb have four-byte
RIP displacements. The check uses the encoded offset to instruction end
and resolves the operands because Capstone reports disp_size 2 here.

## Interpretation and controls

The key order, U256 serializer, integer writer, fixed 32-byte output and
empty code hash support EVM balance, nonce and code hash. The layout also
agrees with the [database probe](../RE-011-node115-evm-identity-batch-8/harness/src/lib.rs).
Names, exact struct type, surrounding database schema and original predicate
definitions remain inferred. The model uses a generic comparison against
Default for balance and nonce. In the same harness, a type-specific zero
predicate with U256::ZERO, U256::default(), limb comparison, is_zero or
little-endian bytes produced 622 bytes. The compiler did not emit the
two zeroed local buffers seen in the node.

The registered Rust 1.95.0 ThinLTO symbol is 631 bytes. Two clean builds
agree. [bodies.bin](bodies.bin) retains the compiler bytes.
[comparison.json](comparison.json) records raw differences, call sites,
operands, helper controls, hashes and FDEs. Raw agreement is 587/631.
All 579 bytes outside five PC32 and eight PLT32 fields agree. Each
field is four bytes with addend -4 and a checked destination. All five
data slices are checked against the object. A one-byte truncation,
shifted start and one-bit mutation at each offset must fail. The full
CFI program agrees including padding. FDE placement differs. No LSDA.

Both 713-byte length helpers agree outside their own relocation fields.
The other helper lengths (source/target) are 1184/1270 for keys, 330/283
for U256, 658/626 for the unsigned integer and 299/285 for the hash.
No helper or caller is registered here. Their identity, further edges,
data placement, runtime behavior and full EVM acceptance remain open.

## Replay

The build uses the existing locked RE-011 block writer harness in a fresh
work folder. The only changes to the copy are the added model and root.
Use Linux x86-64, Python 3, Capstone and pyelftools. No executable is run.

```sh
p=research/work-items/RE-001-node115-residual-evm-account
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-011-node115-evm-block-writers/harness/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/i12balances
python3 "$p/check.py" work/i12balances
objdump -d -Mintel --start-address=0x38c3e70 --stop-address=0x38c40e7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d49a60 --stop-address=0x3d4a1e5 artifacts/node/115/hl-node
```

Registration used `python3 "$p/check.py" work/i12balances --register`
and `make catalogue`. Only the EVM shard owns this window.
