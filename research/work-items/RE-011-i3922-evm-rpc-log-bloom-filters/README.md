# RE-011 #3922 · eth_getLogs bloom filters (alloy library code)

Component evm-rpc (research allocation), dependency `vendored-crates`. Linux x86-64 hl-node #115,
`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
MIT. No gate change. These are published-crate functions, not first-party evm-rpc code.

## Question

The [evm-rpc function inventory](../RE-011-i3922-evm-rpc-function-inventory/README.md) counts
four Location-free callees of the eth_getLogs handler 0x2a2cb70 as private evm-rpc callees (set C):
0x1452780, 0x14528e0, 0x1452960 and 0x1452d50. What are they?

## Result

All four, and the out-of-line callee 0x144f960, are alloy library code. Each compiled body equals the
target outside relocation fields (verify.py, [records.json](records.json)):

| Address | Bytes | Function | Crate |
| --- | ---: | --- | --- |
| 0x1452780..0x14528d7 | 343 | `Vec<BloomFilter>` from_iter in `FilteredParams::topics_filter` | alloy-rpc-types-eth 2.1.1 |
| 0x14528e0..0x1452960 | 128 | `drop_in_place::<Vec<BloomFilter>>` | alloy-rpc-types-eth 2.1.1 |
| 0x1452960..0x1452d41 | 993 | `Vec<Bloom>` from_iter in `FilterSet<B256>::make_bloom_filter` | alloy-rpc-types-eth 2.1.1 |
| 0x1452d50..0x1453136 | 998 | `Vec<Bloom>` from_iter in `FilterSet<Address>::make_bloom_filter` | alloy-rpc-types-eth 2.1.1 |
| 0x144f960..0x144fb4b | 491 | `Bloom::accrue` | alloy-primitives 1.6.1, keccak-asm 0.1.6 |

The handler 0x2a2cb70 calls 0x1452780 (topics) and 0x1452d50 (address) directly. 0x1452780 calls
0x1452960. 0x144f960 is reached only through the GOT slot 0x64dfb90, from the two collects (4 call sites in
the whole image). The windows are registered in
[evm-rpc-log-bloom.json](../../byte-windows/evm-rpc-log-bloom.json) as five new windows, 2,953 bytes, with
`dependency: vendored-crates`. None of the extents was registered before.

## Build fact: asm-keccak

#115 built alloy-primitives with the `asm-keccak` feature. With it, `Bloom::accrue` is a 491-byte
out-of-line function that calls `KECCAK_ASM_SHA3_absorb` / `KECCAK_ASM_SHA3_squeeze`, and the two
`make_bloom_filter` collects call it through the GOT. Without the feature (the server-macro lock), accrue
is 167 bytes and is inlined into collects of 1,178 and 1,167 bytes, so only the 343- and 128-byte functions
match (negative control in [offline.log](offline.log)). The harness is the
[server-macro](../RE-011-i3922-evm-rpc-server-macro/README.md) crate with
`alloy-primitives` features `["serde", "asm-keccak"]`, `keccak-asm = "=0.1.6"` (version from
RE-002 versions.tsv), and a `blooms(&Filter)` function in src/lib.rs that calls
`FilteredParams::topics_filter` and `FilteredParams::address_filter`. The lock resolves sha3-asm 0.1.9,
the only cached release that satisfies keccak-asm 0.1.6.

## Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-011-i3922-evm-rpc-log-bloom-filters
(cd $d && sha256sum -c MANIFEST.sha256)
sh $d/build.sh NEW_DIRECTORY
mkdir OUT
PYTHONPATH=$d python3 -B $d/extract.py "NEW_DIRECTORY/target/release/deps/evm_rpc_api-*.rcgu.o" OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
python3 -B $d/verify.py
```

`verify.py` needs no build. Two builds in different directories gave identical objects.bin and
objects.json. Its controls (a panic line, a source path character, a code byte) each lose a function. The
fourth server-macro control (swapping two data references) needs a function with two distinct data
references and does not apply here; verify.py now skips it in that case.

## Evidence

- Relocations: 36 fields, 15 equal against the target, 21 open. The open ones are the external symbols
  `_rjem_malloc`, `_rjem_sdallocx`, `memcpy`, `memset`, `_Unwind_Resume` and the keccak-asm
  routines, which the object-level linker does not place.
- Commands and outputs: [offline.log](offline.log).

## Limits

- Only these five functions are claimed. The rest of objects.bin is code and data they reach.
- The inventory denominator (198) still counts the four former C rows until it is rerun; they now have
  dependency windows, so a rerun drops them from C.
