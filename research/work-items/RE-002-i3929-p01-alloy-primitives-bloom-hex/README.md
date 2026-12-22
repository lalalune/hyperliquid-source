# RE-002 #3929 p01 · alloy-primitives Bloom::accrue_raw_log, Address fmt_hex and Debug (library code)

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate
functions (`dependency: vendored-crates, vendored-crates:alloy-primitives`), not first-party credit.

# # Result

Three functions on the vendored-crates-p01 list equal one compiled alloy-primitives 1.6.1 body each outside
relocation fields (`verify.py`, [records.json](records.json)):

| Address | Bytes | Function |
| --- | ---: | --- |
| 0x144f630..0x144f95c | 812 | `Bloom::accrue_raw_log(&mut self, Address, &[B256])` (asm-keccak) |
| 0x144fb50..0x144fe2a | 730 | `FixedBytes<20>::fmt_hex::<false>` (const-hex encode inlined, SSSE3 dispatch) |
| 0x1450870..0x145087a | 10 | `<Address as Debug>::fmt` (`mov edx,1; jmp fmt_hex`) |

Registered as three new windows, 1,552 bytes, in
[vendored-crates-p01-alloy-primitives-bloom-hex.json](../../byte-windows/vendored-crates-p01-alloy-primitives-bloom-hex.json).
No extent was registered before (`overlaps.py` prints nothing, see [offline.log](offline.log)).

Of the 9 relocation fields, 4 resolve equal in the target (the `std_detect` cache and the
`const_hex::encode_ssse3` callee of fmt_hex, a 16-byte rodata constant, and fmt_hex from the Debug stub);
5 stay open: the four `KECCAK_ASM_SHA3_absorb/squeeze` GOT calls of accrue_raw_log and one
`std_detect` GOT load. Only the Debug stub has every reference equal.

# # Observations in #115

- 0x144f630 is reached only through GOT slot 0x64dfb88 (one call site, in the unregistered function at 0x43144e0),
  next to slot 0x64dfb90 of `Bloom::accrue` 0x144f960 (registered by
  [RE-011-i3922-evm-rpc-log-bloom-filters](../RE-011-i3922-evm-rpc-log-bloom-filters/README.md)). The body hashes the
  20-byte address and then each 32-byte topic with keccak (rate 0x88) and sets three bloom bits per hash.
- 0x1450870 is in GOT slot 0x64dfba8 (4 call sites: 0x2a02855, 0x2a0291c, 0x43c6475, 0x43c653c, inside two
  `OnceCell Debug` bodies) and in two vtables (0x644b208, 0x64740b0). It jumps to 0x144fb50.
- 0x144fb50 writes the `0x` prefix (`movw 0x7830`) and 40 hex digits.

# # Harness

The harness is the RE-011 log-bloom harness (alloy-primitives 1.6.1 with `asm-keccak`, keccak-asm 0.1.6, the
same Cargo.lock and profile), with three exported callers appended to `src/lib.rs` and called from
`src/main.rs`: `raw_log_bloom` (accrue_raw_log), `addr_debug` and `addr_dyn_debug` (a
`&dyn Debug` use, which keeps `<Address as Debug>::fmt` out of line). Without them ThinLTO drops all
three functions (negative control in offline.log: the unmodified RE-011 harness has none of the three symbols).
`extract.py`, `link.py`, `target.py` are copied unchanged from RE-011. `verify.py` is RE-011's, with
the panic-location controls skipped when no 24-byte location record is reachable (none is, here) and one
code-byte control per function.

# # Reproduce

From the repository root, on Linux x86-64 with rustc 1.95.0 and the crates in the lock:

```
d=research/work-items/RE-002-i3929-p01-alloy-primitives-bloom-hex
(cd $d && sha256sum -c MANIFEST.sha256)
sh $d/build.sh NEW_DIRECTORY
mkdir OUT
PYTHONPATH=$d python3 -B $d/extract.py "NEW_DIRECTORY/target/release/deps/evm_rpc_api-*.rcgu.o" OUT $(cat $d/addresses.txt)
cmp OUT/objects.bin $d/objects.bin
python3 -B $d/verify.py
```

Two builds in different directories gave identical objects.bin and objects.json (offline.log is the second).

# # Unknowns

- Which first-party function 0x43144e0 (3,482 B, calls accrue_raw_log) is; not attributed here.
- The window component is `foundation` (the caller area 0x430d1b0..0x43158c0 is foundation-attributed alloy-trie
  and revm code); the code itself is alloy-primitives.
