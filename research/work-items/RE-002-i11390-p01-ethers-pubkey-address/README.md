# RE-002 · ethers-core public_key_to_address (one window, 426 B; partial: one callee compiles differently)

- Issue: #11390 (rust-core part p01). Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and an offline Rust rebuild;
  the captured binary is not executed.
- Credit: one dependency window (`vendored-crates`, component `foundation`). The body compares equal outside its 12
  relocation fields (378 of 426 bytes raw equal). 11 fields resolve equal. The call of k256
  `AffinePoint::to_encoded_point` names the same function, but this probe compiles that callee to a different body
  (see below). No first-party credit, no gate change.

## Result

| Start | Bytes | Function in the rebuild |
|---|---:|---|
| `0x16a22e0` | 426 | `ethers_core::utils::public_key_to_address` (ethers-core 2.0.14) |

The body calls `to_encoded_point(false)` (GOT slot 0x64e2190, target 0x2f33ed0), checks the SEC1 tag for 4
(uncompressed), asserts that the rest of the key is 64 bytes, hashes it with tiny-keccak `Keccak::v256` (`update`
0x5cda910 and `finalize` 0x5cdad40, both registered as tiny-keccak 2.0.2) into a zeroed 32-byte buffer and returns
bytes 12..32. [windows.json](windows.json) holds the compared bytes, every relocation field and its resolution;
[offline.log](offline.log) holds the build and match output.

## Observations

- In .text, only this function references the strings `invalid tag` (0x47bd5c) and `raw public key must be 64 bytes`
  (0x47be09). Its panic Locations name `/home/ubuntu/hl/code_Mainnet/z_vendor/sec1/src/point.rs` line 193 column 37
  and `/home/ubuntu/hl/code_Mainnet/z_vendor/ethers-core/src/utils/mod.rs` line 406 column 5. The latter is the
  `assert_eq!` line of `raw_public_key_to_address` in ethers-core 2.0.14.
- The relative relocation at 0x64e1388 holds 0x16a22e0, and six indirect calls use that slot (0x15885c2, 0x2a45bca,
  0x2a45ec6, 0x2aeb830, 0x2cb6e50, 0x564a4fa). The owner table lists the function as unknown.
- The differing field: #115 calls a 478-byte `to_encoded_point` (registered as node115-thinlto-2f33ed0 by
  RE-002-node115-k256-link, from the sv2 harness). This probe compiles it to 400 bytes. The caller body does not
  depend on the callee body, but the field is not counted as resolved equal.
- Without the path remap, the two Location fields also differ (file name lengths 87 and 99 against 55 and 66);
  lines and columns already agree.

## Ruled out (probe builds not committed; recorded in the rust-core-p01 notes)

- alloy-primitives 1.6.1 `Address::from_public_key` (same assert text). With the default sha3 backend the hash is
  the inlined `keccak::keccak_p`. With the `tiny-keccak` feature the wrapper is 381 bytes, because alloy keeps the
  output in `MaybeUninit` while #115 zeroes it. ethers-core `keccak256` starts from `[0u8; 32]`, which matches.

## Source and build

[build.sh](build.sh) builds [harness/](harness/) offline with `-C save-temps`: ethers-core 2.0.14,
tikv-jemallocator 0.6.0, rustc 1.95.0, ThinLTO, overflow checks and the default 16 codegen units, with the lockfile
of the RE-001-i3917-bridge-tag6-unlock-encoder harness_min. It remaps the ethers-core and sec1 sources to the
z_vendor paths that the Locations of #115 name. [pack.py](pack.py) runs the relocation matcher of
`RE-002-i3929-rust-core-drop-layouts/tools` over the probe objects, refuses an extent that is already registered and
allows exactly the one documented callee difference. `tests/test_node115_p01_ethers_pubkey_address.py` rechecks the
stored body against the captured bytes.
