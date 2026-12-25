# RE-002 #3929 · Node #115 dictionary arguments at the zlib consumer

Foundation / vendored-crates / vcpkg. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment baseline `2dcdda41af4ee4f4c55ef76c163a98081b025f36`. The shared checkout
advanced to `182798e7465d540736ff1f8a537a903de3e64e24` during analysis.
A scoped git diff found no changes to the vendor sources, ELF, native window
catalogue or either source binary between these revisions.

## Build boundary

The independent tree's `src/node115-db/vendor/vcpkg-0.2.15/Cargo.toml`
declares MIT/Apache-2.0. Vendored libz-sys 1.1.33 declares a build dependency
with requirement 0.2.11, compatible with 0.2.15. Its build.rs reads Cargo TARGET
and guards its sole try_vcpkg call with target.contains("windows"). That branch
would request zlib with include emission and find_package can print Cargo link
metadata. Linux x86-64 skips this call even if Cargo compiles the build helper.
This says nothing about which helper the original build used.

## Observed caller binding

The [initializer evidence](../RE-002-node115-zlib-init-callers/README.md)
identifies 0x6305810. Following its success edges reveals two different
dictionary sources. Addresses below are link-time VAs. Under SysV AMD64,
both sites reload the saved stream into RDI, pass the pointer at dictionary
+0x30 in RSI and test the entire 64-bit length at +0x38 before calling
inflateSetDictionary at 0x6307ce0. The callee saves EDX in EBP at 0x6307d24.
Thus a length of 2^32 would pass the nonempty test and supply zero as the
unsigned 32-bit argument. Whether such a length occurs is unknown.

| Call VA | Dictionary base | Stream and saved slot below RBP | Empty or successful | Init or dictionary failure |
|---|---|---|---|---|
| 0x5db13fb | RIP-relative 0x65001a0 in .bss | 0xb0 and 0x140 | 0x5db1408 | 0x5db12c7 |
| 0x616c88b | pointer loaded from [r13+8] | 0xd0 and 0x110 | 0x616c649 | 0x616c41f |

The first site jumps over the call on zero length. The second branches out
to 0x616c880 on nonzero length and rejoins on EAX zero. A separate call to
LZ4_setStreamDecode at 0x5db11af uses the same static base, offsets and
nonempty test. These observations fit the two GetRawDict users in RocksDB
8.1.1 util/compression.h and libz-sys's uInt signature. A shared empty
UncompressionDict is plausible for the static base. BSS placement alone
cannot establish its initialized contents or runtime reachability.

## Offline replay

From the repository root with Python 3.12.14, pyelftools 0.33 and Capstone
5.0.7 (x86-64 Intel syntax), tested on macOS arm64 with a temporary script
copy against the read-only checkout. The verifier resolves inputs from cwd.

```sh
p=research/work-items/RE-002-node115-local23-vcpkg-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The verifier checks the full ELF digest and independently compares both
source slices from dep-native-libraries-01.json to .text, validating both
hashes per row. Zero differing bytes in 258 and 45 bytes respectively,
without masks. The log records source hashes, exact block bytes and decoded
instructions with RIP-relative LEAs resolved. Five in-memory mutations
change the static base, length offset, branch polarity, call destination
and callee register. All five fail the same instruction checks.

Only the selected blocks and two native bodies were compared. No execution,
build, new coverage or gate claim. Enclosing source identities, target Cargo
versions and build flags remain open. Next trace the constructor or writes
to 0x65001d8 to test the empty dictionary inference.
