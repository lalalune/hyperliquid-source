# RE-011 #3918 | Wide integer via FallibleWriter and Vec

Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference ab47b2846f plus the [record](../RE-011-evm-rmp-signed-5b63fb0/)
and [payload](../RE-011-evm-eip2930-5b5faa0/) probes.
Scope is two vendored-crates dependencies of evm.

## Evidence

ELF VA 0x4f00770..0x4f00911 is one complete 417-byte FDE. The Legacy
and Eip2930 payloads call it at 0x5b5ebac and 0x5b5fbde. The u128
quantity adapter in the Rust probe converts to Alloy U128. Its binary
path writes 16 bytes through 0x57cf4b0 at 0x4f0086e. The text path
loads LowerHex at 0x4fb1750 and calls the string writer 0x57cf860.
The harness checks full-width big-endian bytes and prefixed lowercase
hex for zero, one, the limb boundary, unequal halves and u128::MAX.

The Vec calls at 0x5b5eea0 and 0x5b5fecb target 0x4f000d0..0x4f00305.
This FDE writes c4 and 10 inline and reserves for marker, length and
payload via 0x5963a10. The CFI and 20 bytes at LSDA 0x380e38 agree.

| Profile | Raw equal | RELA fields | Equal outside fields |
|---|---:|---:|---:|
| FallibleWriter | 360/417 | 15 | 357/357 |
| Vec | 503/565 | 17 | 497/497 |

Two independent builds per profile reproduce the same STT_FUNC bytes
for each row. 863/982 raw, 854/854 outside four-byte
PC32, PLT32 and GOTPCREL with addend -4. Every displacement ends at
a decoded instruction boundary. See census.json for target hex, object
hashes, symbols, raw differences, descriptor pointers, GOT slots and
helper sizes. Original object section in bodies.bin. Only terminal LLVM
promotion suffixes are removed from the report after resolution.

The FallibleWriter CFI and 24 bytes at LSDA 0x380e4c agree. The cleanup call at
0x4f0090c targets 0x63f0a50, whose PLT jump goes through 0x64ee178,
a JUMP_SLOT for _Unwind_Resume. The 0x649fc48 descriptor resolves to
the 64-byte ruint path and line 48 column 10. Remapping only in the
final crate left a short path in the dependency and failed this check.
The build remaps the relative and absolute paths in Cargo instead.
With the original inlining decisions the wrapper was 32 bytes. The
probe forces ruint serialization routines inline in private copies.
The Vec build additionally inlines serialize_binary, serialize_bytes,
write_bin and write_bin_len. This yields 565 bytes at 16 codegen units
with 29 differences outside fields near reordered error paths and their
branches. Eight units reproduce the order. That build gives 949 bytes
for FallibleWriter, so these matches require separate profiles. No claim about original source annotations.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12,
Capstone 5.0.7, pyelftools 0.33 and cached locked crates. ThinLTO,
overflow checks, opt-level 3, v0 names and 16 or 8 final codegen units.

```sh
M=research/work-items/RE-011-evm-rmp-signed-5b63fb0
Q=research/work-items/RE-011-evm-rmp-wide-4f00770
W=$(mktemp -d work/rmp-u128.XXXXXX)
(cd "$Q" && sha256sum -c MANIFEST.sha256)
for x in a b; do
    bash "$M/build.sh" "$W/mp-$x" "$x"
    bash "$Q/build.sh" "$W/mp-$x" "$W/uint-$x"
    bash "$Q/build.sh" "$W/mp-$x" "$W/vec-$x" vec
    python3 -B "$Q/census.py" "$W" "$x" > "$W/$x.log"
    cmp "$Q/offline.log" "$W/$x.log"
done
bash "$Q/test.sh" "$W/uint-a"
bash "$Q/test.sh" "$W/vec-a"
```

Use --write for regeneration before registration with register.py
and make catalogue. Each omitted relocation, unmasked byte flip and
shifted, truncated or extended extent fails.

## Limits

Binary helper 0x57cf4b0 and reserve 0x5963a10 match outside fields as controls. LowerHex
and the string writer differ in size in this build. Runtime allocator
bindings, transitive data, vtable targets and linking remain open.
No captured execution, helper credit or gate request. Next compare the
eight-byte counterpart at 0x4fb2950 with the same Vec inlining profile.
