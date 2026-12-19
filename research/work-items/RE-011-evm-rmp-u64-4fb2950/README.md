# RE-011 #3918 | Vec serializer for eight-byte quantities

Linux x86-64 artifacts/node/115/hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 16a103c42a plus the adjacent EVM payload and wide quantity packets. One vendored-crates dependency of evm.
Can the actual 64-bit field monomorphization explain the six calls from
the two previously compared payloads?

## Evidence

At ELF VA 0x4fb2950..0x4fb2b34, one complete FDE of 484 bytes agrees
in extent with the standalone ruint Uint<64,1> Serialize method in the
Vec build. Three calls from Eip2930 occur at 0x5b5fdf9, 0x5b5fe66 and
0x5b5ff12. Three from Legacy occur at 0x5b5edd4, 0x5b5ee3e and
0x5b5ef09. They correspond to chainId, nonce and gas in both payloads.
The first Legacy call is conditional. The [previous field analysis](../evm-family3-typed-envelope-115/encoders/u64/)
records the target marker and fixed-width payload. The test harness
checks binary c4 08 and full big-endian data including zero, boundary
bit 32, a nonuniform word and u64::MAX. It also checks lowercase
prefixed hex under human-readable mode.

## Implementation and comparison

Use the locked [Vec wide profile](../RE-011-evm-rmp-wide-4f00770/)
with four final codegen units and prevent inlining the Uint Serialize
entry in the build copy. The original inlined profile produced a
484-byte serialize_some with four differences at +13, +18, +34 and
+143. It used the opposite RSI and RDX argument order. Eight and
sixteen units with an outlined entry have 30 differences outside
fields from error block order and branches. The four-unit build
reproduces the target ordering twice.

420/484 raw bytes agree. 416/416 agree outside 17 four-byte PC32,
PLT32 and GOTPCREL fields with addend -4. bodies.bin preserves the
whole object section, census.json records target hex, all differences,
source and target hashes, CFI and the matching 20-byte LSDA at
0x38659c. Only terminal LLVM promotion suffixes are removed from
reported names after resolution. Each destination is decoded from a
complete instruction. Checks cover the 0x64a1d98 format descriptor,
ruint source path at line 48 column 10, relocation targets of the
allocator calls and the _Unwind_Resume PLT jump. Shifted, short,
long, omitted-field and unmasked single-byte corruptions fail.

## Reproduce

Linux x86-64 repository root, cached locked dependencies, rustc
1.95.0 with LLVM 22.1.2, ThinLTO, opt-level 3, overflow checks, v0
symbols, Python 3.12, Capstone 5.0.7 and pyelftools 0.33.

```sh
M=research/work-items/RE-011-evm-rmp-signed-5b63fb0
U=research/work-items/RE-011-evm-rmp-u64-4fb2950
W=$(mktemp -d work/mp-u64.XXXXXX)
(cd "$U" && sha256sum -c MANIFEST.sha256)
for x in a b; do
    bash "$M/build.sh" "$W/mp-$x" "$x"
    bash "$U/build.sh" "$W/mp-$x" "$W/uint64-$x"
    python3 -B "$U/census.py" "$W" "$x" > "$W/$x.log"
    cmp "$U/offline.log" "$W/$x.log"
done
bash "$U/test.sh" "$W/uint64-b"
```

Regenerate with --write before initial registration via register.py
and make catalogue.

## Limits

LowerHex at 0x4fb1800 and write_str at 0x57cf5d0 differ in extent.
Reserve at 0x5963a10 matches outside fields as a control. No credit
for these helpers. Indirect call behavior, vtable targets, linking and
whole-component coverage remain open. No captured execution or gate
request. The write_str and LowerHex helpers already have separate registry entries. Next compare their field destinations across builds.
