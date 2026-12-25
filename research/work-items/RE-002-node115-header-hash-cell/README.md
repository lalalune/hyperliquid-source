# RE-002 (#11390) - once_cell Header hash cache shim

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Two complete `.eh_frame` FDEs are equal to the probe outside their relocation
fields, built with rustc 1.95.0 (ThinLTO, one codegen unit), once_cell 1.21.4,
alloy-consensus 2.5.0 and alloy-primitives 1.7.3 (`Cargo.lock`), for
`cell.get_or_init(|| header.hash_slow())` on a `once_cell::sync::OnceCell<B256>`:

| FDE | bytes | raw-equal | function |
| --- | ---: | ---: | --- |
| 0x2a92a50 | 177 | 153 | `FnOnce::call_once` vtable shim of the `initialize` closure |
| 0x2b7b580 | 180 | 156 | the `initialize` closure body itself (`initialize::{{closure}}`) |

Both sit in the same closure vtable at 0x644b068 (0x644b080 = shim, 0x644b088 =
closure body). Each takes the init closure, RLP-encodes the header into a
`Vec<u8>` through `&mut dyn BufMut`, hashes it with keccak256, frees the
vector and stores `Some(hash)` (tag byte and 32 bytes at offset 1).

`census.py` checks where each masked field leads in #115, for both bodies: the
GOT slots 0x64df888, 0x64dfb98 and 0x64df4a0 and their relative relocations to
0x1427910 (alloy-consensus `Header` `Encodable::encode`), 0x144fe30
(alloy-primitives `keccak256_impl`) and 0x635de30 (jemalloc `sdallocx`), all
already registered; the vtable address 0x63f44f0; and `_Unwind_Resume`.

Symbol hashes in the labels come from the build: cargo derives them from the
checkout path of the probe crate, so a rebuild elsewhere gives other `17h…`
suffixes with the same bytes (the 2026-12-22 rebuild changed the shim's from
`hc7edbef24e148de7` to `h50282850bc0bd275`).

## Observations, inferences, unknowns

- Observed: the shim and the closure body are referenced only from the vtable at 0x644b068, which
  once_cell `initialize` 0x2b7b530 (registered) uses. That is called from
  0x2a238e0 and 0x2a26d40, unregistered async functions that call evm-rpc
  handlers (`eth_latestBlockNumber`, `evm_store.rs` block lookup).
- Inferred: an evm-rpc type keeps a header beside a `OnceCell<B256>` block
  hash. The window is attributed to `evm-rpc` with the `vendored-crates`
  dependency tag, because the body is once_cell and alloy code around a
  one-line closure. The struct name in the probe is a stand-in.
- Unknown: the vtable at 0x63f44f0 is taken to be the `Vec<u8>` `BufMut`
  vtable from the call shape; only its address is checked.

## Reproduce

    build.sh A; build.sh B       (two clean output directories)
    python3 census.py --write A B
    python3 census.py
    python3 tools/run_tests.py --only tests/test_header_hash_cell_115.py
