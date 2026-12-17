# RE-011 · #3917 · Bridge pair cleanup

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `36d8c874e239c1c8621dd15eb2c133602a8b574c`. Which destructor does
the [agent builder](../RE-011-node115-bridge-identity-batch-3/) reach
if the [pair encoder](../RE-005-node115-bridge-preimage/) unwinds?

## Evidence

All addresses are original ELF VAs. The call at 0x4526f31 reaches
0x4302cd0..0x4302e41. At 0x4302d9e the encoder drops elements with
stride 40 via 0x3d8fae0. The landing pads at 0x4302de4, 0x4302df9 and
0x4302e0e call the vector destructor at 0x4233c10, the outer destructor
at 0x42328a0 and the recursive destructor at 0x3d8fae0 respectively.
The two 401-byte bodies share their dispatch block offsets. Six calls
in the outer destructor reach the recursive one. The latter calls
itself. The 192-byte vector destructor also calls it on two paths.

[probe.rs](probe.rs) models the observed ABI token storage and drop
behavior using Rust 1.95.0 core and alloc with tikv-jemallocator 0.6.0.
The type names are inferred. Three transparent element wrappers separate
outer collection arms and preserve the common recursive child. Only
the compiler produces code for destruction. The functions that expose
drop pointers are never executed. No new bridge API or type claim.

[verify.py](verify.py) compares complete STT_FUNC sections and decoded
FDEs. PC32 table references are resolved by searching aligned .rodata
for unique tables whose nine signed entries reach the compiler's nine
blocks after applying the object table addends. Both tables match
all 36 bytes. PLT32 uses the child FDE identified from the encoder
and the encoder's unwind target. GOTPCREL uses the release and cleanup
slots checked against .rela.dyn. [Records](records.json) retain the
binding map, all addends and raw difference offsets. The comparator
rejects individual addend shifts, instruction changes, each of the
18 table entry mutations and substitution of the recursive object
for the outer one.

## Reproduce

From repository root with Python 3.12.3, binutils 2.42 and rustc 1.95.0.
The locked Cargo profile selects opt-level 3, checked overflow, one
codegen unit and ThinLTO. Static analysis only.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-4
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4302cd0 --stop-address=0x4302e41 artifacts/node/115/hl-node
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make catalogue
make verify test catalogue-check
```

[Compiler output](body.bin) for 0x42328a0..0x4232a31 agrees on 349
of 401 bytes before resolving 13 RELA fields. [Placement](placed.bin)
gives 401/401 equal with zero masks. Three raw-equal windows, zero
normalized-only and zero unmatched over three FDEs after placement.
Only 0x42328a0 is new and is registered as shared rust-core. The
other two are already registered under action-wire and foundation.
No first-party credit or gate change. Full pair encoding, unwind
metadata, original names and the whole bridge denominator remain open.
The initial pair encoder candidate was 373 bytes versus 369. It is
excluded from the destructor comparison. Next check its cleanup order.
