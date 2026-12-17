# The selected EVM storage update and its LtHash bytes

HL115-036 / RE-011. Target Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. [#2833](../RE-011-node115-storage-key-suffix/README.md) establishes the 52-byte storage-key suffix. The [homomorphic hash packet](../RE-009-node115-lthash-homomorphic-and-hardfork-version/README.md) establishes generic counter and lane arithmetic. This packet supplies the exact full input that reaches that arithmetic for one storage-slot write, plus the caller's early exit.

In 0x3c29370 the first descriptor is exactly 52 bytes. Its first 20 bytes are the address at input+0x20. The next 32 are four byte-swapped source qwords in reverse limb order. The second descriptor is the output of 0x43bee90. The SSE shuffle reverses each half and swaps their destination halves; it returns all 32 source value bytes in reverse order. The join 0x3d9e820 advances descriptor addresses by 24 and appends the exact length and bytes of each in order. The resulting LtHash element is 84 bytes. The dynamic database table prefix is absent from this element.

For an ordinary present old value the caller checks two 16-byte halves. Their equality masks combine before the branch at 0x3c288a6. If all 32 bytes match, control jumps to the epilogue at 0x3c28a70, beyond both mix calls and the store call at 0x3c28a6b. Otherwise it subtracts the old element, adds the new one and reaches the store. The ordinary absent branch starts at the addition. The Rust method takes the prior lookup as supplied, updates only the caller's storage lane, and returns the selected store decision. This excludes native lookup errors, writing RocksDB and other EVM families.

Reproduce from the repository root with the #115 artifact, Capstone 5.0.7 and the independent Python blake3 package at 1.0.8.

```sh
python3 -B research/work-items/RE-011-node115-storage-slot-lthash-update/verify.py
python3 -B research/work-items/RE-011-node115-storage-slot-lthash-update/reference.py
cargo test --offline --locked --manifest-path src/node115-abci/Cargo.toml --test storage_slot_lthash
```

The two [reference rows](expected.tsv) retain independent complete 2,048-byte XOFs. The byte patterns distinguish limb and value byte order. Tests exercise insert, change and unchanged, compare every lane and both counters, and isolate the no-op on an inconsistent counter boundary where subtract-then-add would observably differ.
