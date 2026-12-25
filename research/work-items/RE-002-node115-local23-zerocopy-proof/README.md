# RE-002 #3929 · zerocopy storage at the #115 refill boundary

Component `vendored-crates`, local23-zerocopy. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `60f37a3dbb139b1a97a439870818732b3143ad35`.

## Result

The candidate storage layout explains how three unaligned 16-byte stores
and one 8-byte store supply two overlapping 32-byte loads and a separate
aligned 16-byte field. The proof tracks 48 distinct byte positions from
the initialization join through the object layout. It also identifies
which original bytes supply the unchanged addend at eight output stores.
This joins the separate [initializer](../RE-001-node115-thread-rng-init-emulation/README.md)
and [sign-bit dispatch](../RE-002-node115-dispatcher-sign-exit/README.md)
observations to a checked Rust type. Neither earlier packet is a replay input.

### Static observations

Addresses are ELF VAs. The verifier reads signed PC-relative starts and
lengths at FDE+8 for four indexed records, decodes the complete ranges and
logs raw body hashes. It checks selected paths only. No masks or catalogue
difference lists are used.

At 0x5bb9453 the three aligned slots at rsp+0x40, +0x50 and +0x60 move to
rsp+8, +0x18 and +0x28. After successful allocation, the loads starting at
rsp, +0x10, +0x20 and +0x30 cut across those slots. Numbering the original
bytes from zero gives this mapping.

| Store VA | Object offset | Bytes in increasing address order |
|---|---|---|
| 0x5bb950b | 0x118 | 8 unknown, 0–7 |
| 0x5bb9512 | 0x128 | 8–23 |
| 0x5bb9519 | 0x138 | 24–39 |
| 0x5bb9525 | 0x148 | 40–47 |

Thus the state begins eight bytes into the first store and ends immediately
before the budget at +0x150. The direct caller at 0x15013e7 passes
RDI=object+0x120, RDX=object+0x10 and ESI=6. R_X86_64_RELATIVE at
0x64e0980 selects 0x5bba800. On the warm-cache AX sign branch, 0x5bbaf92
tail-jumps to 0x5bbb630 with these arguments intact.

The aligned read and write at RDI+32 cover bytes 32–47. The two wide loads
at 0x5bbb675 and 0x5bbb679 fetch bytes 0–31 and 16–47. Both high halves
are replaced by copies of the respective low halves in YMM6/YMM7.
Scanning explicit XMM/YMM3 and 4 uses throughout the body shows that
only their low halves recur as original addends. For k=0..3, bytes 0–15
feed the packed addition stored at object+0x20+64k and bytes 16–31 feed
object+0x30+64k. These are addend positions, not output values. Neither
overlapping load needs an extra field beyond the 48 bytes.

### Source comparison and limits

Under `src/net-utils/vendor`, `ppv-lite86-0.2.21/Cargo.toml` requests
zerocopy 0.8.23 with simd under Cargo's compatible version rule.
Its x86_64/mod.rs invokes the zerocopy macro for the repr(C)
`vec128_storage` union. The union arm in `zerocopy-0.8.66/src/macros.rs`
preserves representation and checks traits and padding. The MIT probe
compiles the actual `rand_chacha-0.3.1/src/guts.rs` type, tests all three
field types, FromBytes and IntoBytes, and asserts size/alignment 16/16
for storage and 48/16 for ChaCha with b/c/d at 0/16/32. This matches
the duplicated b/c lanes and separate d access in refill_wide_impl.

The vendor inventory identifies rand_chacha 0.3.1. The independent
`src/net-utils/vendor/zerocopy-0.8.66/Cargo.toml` is a licensed candidate
(BSD-2-Clause OR Apache-2.0 OR MIT). The proof uses direct rustc metadata
compilation with simd for zerocopy and std for ppv, bypassing Cargo and
build scripts. No original Cargo resolution, unique zerocopy version,
runtime trait call, linked image or full build follows. Other versions
may give identical storage. The next identity question is whether a
separate retained consumer has a version-specific expansion or location.

Assume the normal allocation path, preserved caller stack slots, a
16-byte aligned object and the same object layout at both sites. This
is a layout join across disjoint sites, without claiming that a particular
allocation reaches the caller unchanged. No runtime feature selection,
round arithmetic, alternate branches or whole-component gate is claimed.

## Offline replay

From the repository root with work/ present, Python 3.12.14, Capstone
5.0.7, pyelftools 0.33 and installed Rust 1.95.0 with Linux x86-64 std
(tested from macOS arm64), run

```sh
p=research/work-items/RE-002-node115-local23-zerocopy-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Two runs produced identical stdout. The three independent in-memory
controls re-decode modified instructions after target authentication.
Shifting the +0x128 store back eight bytes breaks state byte zero.
Changing either insert selector from one to zero leaves the adjacent
field in the upper lane and fails the corresponding duplication check.
Only temporary compiler metadata is written under work/ by the verifier.
No target execution, linking or network access.
