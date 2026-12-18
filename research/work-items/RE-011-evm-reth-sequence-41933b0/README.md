# RE-011 #3918 | Transaction sequence writer at 0x41933b0

Linux x86-64 node #115 artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
EVM path, foundation allocation, vendored-crates only. Base 456c5f3bac
plus the tx-collect and reth-inner packets. Does the 908-byte gap between
the Reth115 block and signed row writers correspond to rmp-serde 1.3.0
collect_seq, including the buffered branch?

## Evidence

The only E8 scan hit comes from 0x44ef089. The full .eh_frame range
[0x41933b0,0x419373c) uses a vector pointer at +8, length at +16 and
304-byte stride. All coordinates are ELF VAs. The high half of the
length is tested at 0x41933db. For lengths through u32::MAX the array
header goes to 0x3d50270. If writer +12 is set, the first element is
split off, guarded against empty input and written via 0x419346b.
The remaining loop calls the same writer at 0x41934b9. Both call
0x44f18f0. The end method is at 0x41acea0.

A length of 2^32 or more branches to 0x419353a and requests 128
bytes. The buffered writer at 0x44f1bd0 is called from 0x419360b.
The alternative at 0x41935dd calls 0x44f18f0 when capacity has the
high-bit sentinel. At 0x419361b a successful buffered write with
count u32::MAX reaches the checked-add failure path before increment.
The Location at 0x6481ff8 resolves via RELATIVE to 0x43ec7e, the 61-byte
rmp-serde source path recorded in offline.log, line 525 column 17.
Both the object Location and its R_X86_64_64 filename relocation
are checked. The ordinary and exceptional free sites use GOT
0x64df4a0. Cleanup at 0x419371a skips nonpositive capacity and
resumes via 0x63f0a50. census.json records the other slot resolutions,
every instruction site, call symbol, direct helper extent and both FDEs.

## Implementation and comparison

wire.rs is an MIT probe using the locked rmp-serde 1.3.0 (MIT),
rmp 0.8.15, serde 1.0.229 and the transaction harness. Only the
public dependency's collect_seq instantiation is measured. The Row
adapter projects selected scalar fields from the real 304-byte layout
model to exercise struct and variant dispatch. Its payloads and
signature are deliberately incomplete. No probe row serializer is
credited. See the separate reth-inner comparison for 0x44f18f0.

Two builds yield 861/908 raw bytes equal, 856/856 outside seven
PLT32, five GOTPCREL and one PC32 relocation, each four bytes with
addend -4. One relocation-qualified body, zero raw-equal. bodies.bin
is the untouched STT_FUNC. The 84-byte FDE agrees outside the CIE,
initial PC and LSDA pointers. The 44-byte LSDA agrees in full.
A prior label-only row produced 844 bytes. Forcing the row serializer
out of line also for the byte-probe serializer produces 1,319 bytes.
Growing the row by a u64 preserves extent but changes unmasked bytes.
offline.log includes these latter two controls and short/long, opcode,
missing and duplicate relocation controls. Without remapping the
dependency during its build, the same text referenced a different
Location (93-byte local path in the initial trial).

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33
and cached locked dependencies. census.py uses cargo +1.95.0 --offline
--locked --release -j5, remapping the rmp-serde crate root to
/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde. The probe uses rustc
+1.95.0, edition 2021, object emission, opt-level 3, overflow checks,
ThinLTO and 16 codegen units. No captured binary execution.

```sh
D=research/work-items/RE-011-evm-reth-sequence-41933b0
objdump -d -Mintel --start-address=0x41933b0 --stop-address=0x419373c artifacts/node/115/hl-node
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Regenerate with --write --register and make catalogue. No whole-ELF,
CIE, vtable, helper implementation or behavior claim. No gate change.
Next compare the alternative signed row writer at 0x44f1bd0.
