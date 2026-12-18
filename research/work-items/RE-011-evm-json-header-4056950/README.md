# RE-011 #3918 | EVM database marker and JSON header, withdrawal and queue readers

Component evm and shared dependencies. Linux x86-64 node #115,
artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6c7e8e3fb0. Does the full JSON build explain the second withdrawal
reader and header, the database marker, and the cleanup reached from
these and previously measured readers? Static partial result. No gate.

## Observations

Addresses are ELF VAs with exclusive ends. census.json contains the
unique full FDE, CIE, CFI, LSDA, complete target bytes, source STT_FUNC
symbol and offset, every relocation, helper bounds, table and descriptor
links and decoded direct xrefs per record. The E8/E9 scan checks instruction
starts by decoding from parent FDEs. It does not inventory indirect callers.

* EvmState at 0x1f8aeb0 calls 0x2699f40 at 0x1f8b1ca and 0x1f8b2e2.
  The 505-byte reader calls two variant seeds at 0x1e229d0 and 0x1dec990
  and the struct visitor at 0x1e08c10. It references the struct variant
  diagnostic via 0x6422a60. In the other family, 0x3f83b17 calls the
  926-byte 0x3fa4850. The 498-byte caller at 0x3f83a50 omits the
  mov esi,8 and xor edx,edx seen before 0x269a00e. The two calls from
  EvmState at 0x40ea47c and 0x40ea60f reach that shorter caller. The
  compiled enum symbol at this second site binds to the same struct
  visitor symbol and destination as the measured 0x3fa4850.
* The 23-element Header diagnostic at 0x7c3873 is reached through
  0x647d2d0. The 24 PC32 entries at 0x7c048c resolve to instructions
  inside 0x4056950..0x405b0d1. The ommer visitor calls it at 0x38a2e6f,
  the sealed header reader at 0x401be51 and 0x401c16f. The latter parent
  0x401bb80 has independent evidence in RE-002-node115-vendored-p16-json-readers.
  At 0x401c10d and 0x401c1cf it references header and hash.
* RE-002-node115-serde-alloy-withdrawals left 0x40d2900 at 2976
  compiled bytes against 3058. The Vec visitor at 0x38a8670 references
  Withdrawal at 0x7ca2a5 then calls 0x40d2900 at 0x38a8741. The full
  reader now matches outside 69 object fields. Its four-element diagnostic
  is at 0x7c2aee. At 0x40d2c67 the reader subtracts five from key length,
  dispatches lengths 5 through 14 via 0x7c1170, and uses 0x40d2e10 for
  lengths outside this range and all six lengths from 8 through 13.
  The length-five arm at 0x40d2c85 compares the four bytes inde then x.
  All ten entries reach instruction starts.
* The vector of headers is read from 0x40e4486 and 0x40e4ba2. The
  authorization list is read from 0x4078874. HyperEvm at 0x4044ce0
  calls the native vector reader twice, the ERC20 vector and deque
  readers once each. The three pair readers are reached at 0x37a8a46,
  0x3772655 and 0x38afce4. The last calls 0x4065df0 for its transaction.
* Each of seven parents binds its exact object drop symbol to the
  independently measured cleanup destination. Two distinct symbols
  for Header and SealedHeaderWire have identical 138-byte object bodies.
  The four calls in 0x4056950 reach 0x3f1f680, the four in 0x401bb80
  reach 0x3f1b5c0. Neither extent overlaps another. The comparison
  counts each target extent once. Names are inferred from the Rust
  specializations and parent evidence. The drops alone cannot identify types.

## Implementation and comparison

Reuse the independent Rust records in RE-011-node115-evm-json-readers/harness,
especially l/src/lib.rs and l/src/node.rs. Use the full opt-level 3 build
in RE-011-evm-json-tx-1eddfc0/census.py including its other.rs extra
io::Error specializations, serde_json 1.0.152 and the path remap to
/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json. The temporary project
uses its pinned lock with the same local dependency substitution as that
packet. The second database family alone uses another build that
replaces the first inline attribute of deserialize_enum with inline(never)
in a temporary serde_json copy, without a line shift. In this build
deserialize_enum and struct_variant share a compilation unit. The shorter
call sequence is consistent with dead argument elimination. A separate
trial applying inline(never) also to struct_variant gave 499 bytes.
These compiler experiments do not establish the original source attributes.

Two clean cargo +1.95.0 build --offline --release --locked -j5
runs per configuration use ThinLTO, overflow checks, v0 names and save-temps. The comparator
checks complete Rust paths and bijective remapping for compiler symbol
drift. bodies.bin holds only compiler output. No target execution.

| Inferred function | VA range | Raw equal | Relocations |
|---|---|---:|---:|
| EvmDb | 0x2699f40..0x269a139 | 438/505 | 17 |
| Header | 0x4056950..0x405b0d1 | 17061/18305 | 334 |
| Withdrawal | 0x40d2900..0x40d34f2 | 2795/3058 | 69 |
| EvmDbSerde | 0x3f83a50..0x3f83c42 | 432/498 | 17 |
| NoEvmDb | 0x3fa4850..0x3fa4bee | 816/926 | 28 |
| ERC20-deque | 0x3fc4dd0..0x3fc525a | 1034/1162 | 33 |
| Authorization-list | 0x3fc63d0..0x3fc6605 | 482/565 | 21 |
| Header-list | 0x3fc86d0..0x3fc89bc | 649/748 | 25 |
| Native-list | 0x3fc98f0..0x3fc9b22 | 479/562 | 21 |
| ERC20-list | 0x3fcf0c0..0x3fcf3ed | 716/813 | 25 |
| Block-hash-pair | 0x3f5c690..0x3f5ca87 | 906/1015 | 28 |
| Mempool-row | 0x3f52b80..0x3f52fdf | 994/1119 | 32 |
| Timed-transaction | 0x3f64890..0x3f64d31 | 1038/1185 | 38 |
| SealedBlockWire-drop | 0x3f1b230..0x3f1b2ec | 155/188 | 9 |
| SealedHeaderWire-drop | 0x3f1b5c0..0x3f1b64a | 119/138 | 5 |
| Header-drop | 0x3f1f680..0x3f1f70a | 119/138 | 5 |
| Authorization-list-drop | 0x3f255a0..0x3f25626 | 115/134 | 5 |
| Header-list-drop | 0x3f26c90..0x3f26da9 | 258/281 | 6 |
| Timed-transaction-drop | 0x3f27c90..0x3f27d1b | 113/139 | 7 |
| ERC20-list-drop | 0x3f295a0..0x3f296fb | 325/347 | 6 |
| Native-list-drop | 0x3f2ad60..0x3f2adec | 122/140 | 5 |
| ERC20-deque-drop | 0x3f2d9d0..0x3f2da81 | 156/177 | 6 |
| TxLegacyWire-drop | 0x3f46250..0x3f462da | 118/138 | 5 |
| TxEip1559Wire-drop | 0x3f465a0..0x3f466c1 | 261/289 | 7 |
| TxEip2930Wire-drop | 0x3f466d0..0x3f467e1 | 245/273 | 7 |

25 relocation-qualified, zero fully raw-equal and zero unmatched in this
selection. Only the EvmDb adapter is assigned to evm (438/505 raw).
The next twelve are attributed to vendored dependencies (27402/29956),
including the Ethereum records following the existing Header and Withdrawal
visitor allocations. The twelve result drops belong to rust-core (2106/2382).
Overall 29946/32843 raw, 29799/29799 outside 761 disjoint four-byte fields
(353 PLT32, 236 PC32 and 172 GOTPCREL, addend -4). No other text masks.
The replay checks 194 direct data references, nested descriptor relocations,
dynamic symbols for memcpy and unwinding, the personality pointer and
one-to-one destinations per function. operands.py checks signed instruction
operands, masks, disjoint extents and all 34 table labels independently.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU
binutils 2.42, rustc 1.95.0. Run from the repository root with work/ available.

```sh
D=research/work-items/RE-011-evm-json-header-4056950
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/census.py" >work/header-json.log
cmp "$D/offline.log" work/header-json.log
python3 -B "$D/operands.py"
objdump -d -Mintel --start-address=0x401bb80 --stop-address=0x401c76f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x38a8670 --stop-address=0x38a8817 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3f83a50 --stop-address=0x3f83c42 artifacts/node/115/hl-node
```

Use --write to refresh the comparison and --register before make catalogue
on a tree without the entries. offline.log records the repeated builds and
rejection of shifted tables, short/long bodies, flipped opcodes, missing
and duplicate relocations and changed data. checks.rs exercises the
independent model with the empty database variant, required and optional
header fields, malformed widths, duplicates and the u64 withdrawal limit.

## Limits

These matches do not identify all helpers or the full source graph.
Unmeasured callees, external code, remaining vtables, linked placement
and the whole EVM denominator remain open. The Rust fixtures only test
the model. Next compare the enclosing EvmState readers at 0x1f8aeb0 and
0x40ea0d0, particularly the paths that discard a partial block hash map.
