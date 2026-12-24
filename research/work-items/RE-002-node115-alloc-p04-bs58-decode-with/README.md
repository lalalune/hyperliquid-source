# RE-002 alloc-p04: bs58 Vec<u8> decode_with at 0x3d9e6a0

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only. Nothing
is executed except the compiler, and the node is read as bytes.

## Result

One complete #115 FDE, 0x3d9e6a0..0x3d9e818 (376 bytes), equals `<&mut Vec<u8> as bs58::decode::DecodeTarget>::decode_with`
from bs58 0.5.1 outside its 9 relocation fields. Every field resolves consistently: `memset` and
`bs58::decode::decode_into` (0x161b4d0) through the GOT, `slice_index_fail` and `panic_const_add_overflow` through the
GOT, `RawVecInner::reserve::do_reserve_and_handle` 0x43bd910 directly, and three panic locations, which #115 holds as
`/home/ubuntu/hl/code_Mainnet/z_vendor/bs58/src/decode.rs` lines 106 to 108. `records.json` lists every operand.
The window is registered as `action-dispatch` with dependency `vendored-crates`. It is bs58 library code, not
first-party code.

## Source and build

The program is the harness of [RE-010-node115-action-dispatch-hash32-parse-44daf80](../RE-010-node115-action-dispatch-hash32-parse-44daf80/)
(`parse_hash32`, whose base58 arm is `bs58::decode(s).into_vec()`), unchanged and built as that packet builds it:
rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 5 codegen units, bs58 0.5.1 with the `check` feature, its
Cargo.lock. That packet notes that this build keeps `decode_with` as a call in another codegen unit, as #115 does at
0x44daff2. It does not compare that function. `rebuild.py` takes the one `decode_with` instance from the post-LTO
objects. It uses the comparison module of RE-001-node115-alt-l1map-rows (relocation masking, operand resolution,
exception-table check). A bs58 panic location is compared by its path from `bs58/` on, its line and its column.

## Observations

* The only caller is 0x44daff2, inside 0x44daf80 (registered by RE-010 as the 32-byte base58 or hex parser, action-dispatch).
* The result is `Result<usize, bs58::decode::Error>`. The value 0x110006 at +8 is the niche of the error's `char` field.

## Check

    python3 research/work-items/RE-002-node115-alloc-p04-bs58-decode-with/rebuild.py            replay bodies.bin
    python3 research/work-items/RE-002-node115-alloc-p04-bs58-decode-with/rebuild.py --build DIR   compile and compare
    python3 -m unittest tests.test_node115_alloc_p04_bs58_decode_with

`offline.log` is the output of `offline.py DIR`.
