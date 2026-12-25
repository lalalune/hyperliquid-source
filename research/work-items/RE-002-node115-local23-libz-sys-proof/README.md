# RE-002 #3929 · Node #115 inflate retry and exit ABI

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
Repository baseline `ec24eb22a5a00d1adcfd3087caaeaef3f46f8582`

## Evidence

The [initializer packet](../RE-002-node115-zlib-init-callers/README.md) identifies two raw inflate setups. The [native source comparison](../RE-002-node115-zlib-source-link/README.md) supplies the native function labels. This check follows each consumer through its later status dispatch, full growth block and retry edge, and both calls to inflateEnd. All addresses are link-time VAs. The verifier hashes the ELF, the two complete native callee ranges and four independent source inputs directly. No catalogue difference list, byte masks or binary execution.

| Consumer context (indexed FDE start) | Stream / saved pointer, offsets below rbp | inflate call | EAX 0 growth | EAX 1 finish | Other status cleanup call |
|---|---|---|---|---|---|
| 0x5db0df0 | 0xb0 / 0x140 | 0x5db1464 | 0x5db1b5c | 0x5db1b0d | 0x5db1481 |
| 0x616c010 | 0xd0 / 0x110 | 0x616c6a4 | 0x616cb40 | 0x616caf0 | 0x616c6c1 |

Both load the saved stream into RDI and set ESI to 2 before calling 0x6305940. At 0x6305970 the callee copies RDI to R12. Its loads at 0x63059cf and 0x6305a02 independently agree with the LP64 output pointer at +24 and unsigned count at +32. On status 1 both subtract that count from capacity in 32 bits before calling 0x6307c40 at 0x5db1b22 and 0x616cb0a. Other nonzero statuses go directly to the same cleanup function.

On zero, both compute a capacity increment of max(10, floor(n/5)). The 64-bit product uses 0xcccccccd = (2^34 + 1)/5. After shifting right 34, the extra term n/(5 × 2^34) is below 1/20 for unsigned 32-bit n, too small to change the floor. The capacity addition uses 32 bits. Calls through slots +0x98 and +0xa0 surround a copy of n bytes at 0x5db1ba8 and 0x616cb9a. Both resolve through PLT 0x63f0a60 and JUMP_SLOT 0x64ee180 to memcpy. Each stores the new pointer plus n and the capacity difference into the two output fields, then jumps to 0x5db1458 or 0x616c698 to resubmit the stream.

## Interpretation and limits

The constants and layout come from `src/node115-db/vendor/libz-sys-1.1.33/src/lib.rs` under stock SysV LP64 assumptions. The two paths agree with `Zlib_Uncompress` in the vendored librocksdb-sys 0.11.0+8.1.1 compression.h, including the minimum increment, copy length and stream updates. Allocation and release roles are inferred from argument flow and that source. Concrete virtual targets, enclosing source identities, intervening paths from initialization, runtime reachability and original Cargo graph remain unresolved. The indexed FDE starts are context only.

The independent implementation's libz-sys 1.1.33 ships a stock header declaring 1.4. Both initializer sites reference 1.3.1. ABI agreement does not identify a unique target crate, a Rust FFI call, or the target build flags. No new coverage or acceptance claim.

## Replay

Tested offline on macOS arm64 with Python 3, Capstone 5.0.7 and pyelftools 0.33. From the repository root with work/ present, run

```sh
python3 -B research/work-items/RE-002-node115-local23-libz-sys-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-libz-sys-proof/offline.log work/recheck
(cd research/work-items/RE-002-node115-local23-libz-sys-proof && shasum -a 256 -c MANIFEST.sha256)
```

[Raw output](offline.log) records half-open instruction ranges, hashes, nine growth checks and four rejected single-bit edits in memory. Each caller's altered call lands at 0x630593f and its altered count store moves one byte forward. The same decoded instruction checks reject these changes independently of the ELF digest.
