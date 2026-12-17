# RE-011 · EVM records read from a byte string (#3918)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: does the checkpoint harness of
[RE-011-alt-evm-decoders](../RE-011-alt-evm-decoders/README.md) also build the
EVM readers that #115 keeps as separate functions and that no packet had
registered? 35 complete FDEs (30,761 bytes, 28,352 raw-equal) match outside relocation
fields. The harness source is used unchanged.

## Observations

rmp-serde hands a MessagePack `bin` value to the record's sequence reader, one
byte per field. #115 keeps that reader out of line, in three code copies.

| Record | Text in #115 | Addresses |
|---|---|---|
| `BlockBodyWire` | `struct BlockBodyWire with 3 elements` | `0x17fe3e0` `0x2f82500` `0x47d53f0` |
| `BuildBlockContext` | `struct BuildBlockContext with 3 elements` | `0x1828400` `0x48017b0` |
| `EvmState` | `struct EvmState with 2 elements` | `0x183af40` `0x2fc0cd0` `0x4813180` |
| `Header` (published crate type) | `struct Header with 23 elements` | `0x183c860` `0x2fc35c0` `0x4814940` |
| `SendToEvmData` | `struct SendToEvmData with 5 elements` | `0x1841970` `0x2fc83f0` |
| `L1ToEvmNativeTokenTransfer` | `struct L1ToEvmNativeTokenTransfer with 2 elements` | `0x184df80` `0x2fd4940` `0x48255c0` |
| `TxEip7702Wire` | `struct TxEip7702Wire with 10 elements` | `0x2f83e10` `0x47d6d00` |
| `SealedBlockWire` | `struct SealedBlockWire with 2 elements` | `0x2f86900` `0x47d9740` |
| `SealedHeaderWire` | `struct SealedHeaderWire with 2 elements` | `0x2f86c30` `0x47d9a70` |
| `SignedAuthorizationWire` | `struct SignedAuthorizationWire with 6 elements` | `0x2f8df80` `0x47e0cc0` |
| `EvmBlockWire`, then conversion | `EvmBlockWire`, `Reth115` | `0x22eb9a0` `0x4212c50` `0x5af82c0` `0x5af83d0` |
| `TransactionSignedWire`, then conversion | calls the registered reader, or its own name | `0x22ebbf0` `0x4213160` `0x5af8470` `0x5af84f0` |
| `(U256, B256)` pair (published crate code) | `a tuple of size 2` | `0x1815400` `0x2fa04f0` `0x47f02b0` |

29 windows (18,935 bytes) are `evm`. `Header` and the pair (11,826 bytes) carry
the dependency tag.

## Method

`run.py` takes the functions of three builds of the harness (default, `wire-only`,
`bytes-seq`) after ThinLTO and compares them with complete #115 FDEs of equal
length, using `census.py` of RE-008-alt-state-decoders. It adds one check: each
borrowed string operand (the "struct X with N elements" texts) must be equal in
our object and in #115. That text, not the address, decides the attribution.

## Limits

* Relocation fields are masked. `census.json` counts their targets by kind;
  callee identity is only checked where the attribution uses the callee's name.
* The harness also builds readers of consensus and staking records that match
  unregistered FDEs. They are left to the packets of those components.
* The second copies `0x2fae280` (`BuildBlockContext`) and `0x48195f0`
  (`SendToEvmData`) do not match any of the three builds and stay open.
* No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-011-node115-evm-seq-visitors
h=research/work-items/RE-011-alt-evm-decoders/harness
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $h && cargo +1.95.0 fetch --locked)
(cd $h && CARGO_TARGET_DIR=$OUT/a cargo +1.95.0 build --release --offline --locked)
(cd $h && CARGO_TARGET_DIR=$OUT/b cargo +1.95.0 build --release --offline --locked --features wire-only)
(cd $h && CARGO_TARGET_DIR=$OUT/c cargo +1.95.0 build --release --offline --locked --features bytes-seq)
python3 -B $p/run.py --verify --rebuild $OUT/a/release/deps $OUT/b/release/deps $OUT/c/release/deps
python3 -B -m unittest -v tests/test_evm_seq_visitors_115.py
```

No captured program is executed.
