# RE-001 node 115: Vec<L1ToEvmErc20Transfer>::clone (0x5b40120)

Status: one new relocation-qualified window, 950 B at 0x5b40120..0x5b404d6 (931 B raw-equal, 24 B in 6 relocation
fields, 926/926 non-relocation bytes equal). The code is alloc Vec<T>::clone with the element derive(Clone) inlined;
it is tagged dependency rust-alloc under the component of its element type (foundation, as the registered drop
glue 0x5b28340 is).

## Observations (from the #115 bytes, see offline.log and windows.json)
- 0x5b40120 is a complete .eh_frame FDE of 950 B. It allocates len*0xc0 bytes and copies 192-byte elements; the
  only non-Copy part is a bytes::Bytes at element offset 0x28 (vtable pointer, null for None), cloned by calling the
  first vtable entry.
- One direct caller, 0x55ed4e2. The unwind path calls 0x5b28340, registered as
  core::ptr::drop_in_place::<alloc::vec::Vec<alt_evm_decode::node::L1ToEvmErc20Transfer>> (node115-alt-decode4-5b28340).
  The probe unwind call goes to its own drop_in_place<Vec<L1ToEvmErc20Transfer>>, so the destination binds by type.

## Method
probe/ is a rustc 1.95.0 bin crate (jemalloc, thin LTO, overflow checks, codegen-units 16, legacy mangling, bytes
=1.11.1 per the shared crate-version table) with the L1ToEvmErc20Transfer / SendToEvmData field lists of the
reconstructed spot_evm.rs harness types, derive(Clone) added. build.py --build extracts the post-ThinLTO object body
of Vec<T>::clone into bodies.bin; --match compares it with every .text FDE of the same length (relocation fields
masked) and records the relocation destinations; --register writes
research/byte-windows/foundation-erc20-transfer-vec-clone.json. Only one FDE in .text matches.

## Negative controls (offline.log)
- codegen-units 1: the body becomes 895 B.
- variants.py: send_to_evm_data without Option gives 673 B; dropping the user field gives 845 B.
  wei as [u8; 32] instead of [u64; 4] compiles to the same bytes, so the U256 representation is not fixed by this window.

## Unknowns
- The caller 0x55ed4e2 and the struct it clones are not identified.

Reproduce from the repository root: python3 research/work-items/RE-001-node115-alloc-erc20-transfer-vec-clone/build.py --build, then --match;
python3 tools/run_tests.py --only tests/test_erc20_transfer_vec_clone_115.py. Static only: the captured binary is read, never executed.
