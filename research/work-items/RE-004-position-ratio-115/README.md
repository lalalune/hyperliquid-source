# RE-004 #3908 · Which positions survive a withdrawal ratio?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 8294511e1f. One complete ELF VA range
[0x4478670, 0x44789d0), assigned to assets by the
[residual ledger](../RE-001-node115-fde-residual-ledger-s3/residual.tsv).
The [withdrawal study](../RE-010-node115-vault-withdrawal/README.md)
identifies the caller argument as the displayed ratio.

## Reproduce

Run from the repository root with the pinned image, vendored dependencies
and Linux x86-64 rustc 1.95.0. Only the independent Rust tests execute.

```sh
p=research/work-items/RE-004-position-ratio-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x4478670 --stop-address=0x44789d0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2c40d0f --stop-address=0x2c40d75 artifacts/node/115/hl-node
```

[replay.sh](replay.sh) builds locked dependencies offline and records
tool versions and hashes. It compiles the numeric helper and output type
in separate crates and saves the ThinLTO objects under ignored work/.
The two builds check [records.json](records.json) and [bodies.bin](bodies.bin).
The latter holds the unplaced Rust symbol.

## Evidence

* In the caller at 0x2c3f5e0 the kind comparison at 0x2c40d0f selects
  1. At 0x2c40d66 the double at stack +0x450 feeds XMM0 before the
  0x2c40d6f call through 0x64e7bd0. The two UCOMISD/JAE pairs reject
  ratios <= 0 and >= 1 and write the absent vector niche. Unordered
  passes both, so NaN still visits the account and yields an empty vector.
* Lookup 0x4716be0 gets owner +0x60 and a 20-byte key. The load at
  0x44786cc checks the Once word at 0x64fdaf8 even on a hit. CMOVNE
  selects the returned user over the shared 0x64fda80 fallback.
  The [default initializer](../RE-004-node115-defaults-and-chain-next/)
  at 0x44e9f40 supplies an empty deque.
* NEG/JNO at 0x44786ee distinguishes the tree niche from the ring.
  The tree calls 0x37c5ba0. The ring advances 72 bytes, switching spans
  at 0x4478808. At 0x4478856 signed size at value +16 converts to f64
  before multiplication. Nonfinite products become zero. Signed conversion
  truncates, with a separate upper fixup above 2^63 − 1024. At 0x44788bd
  the sign tests skip zero. Each 24-byte output at 0x44787d9 stores
  the key, positive-side flag at +8 and unsigned magnitude at +16.
  Names for the fields and backing containers are inferences.

## Implementation and comparison

[ratio.rs](ratio.rs) uses the iterator wrapper pattern in
[src/node115-fees](../../../src/node115-fees/src/referral_volume.rs).
A bare enum iterator produced 864 bytes but SETNE DL omitted the target's
SIL transfer at 0x4478712 and shortened JAE at 0x4478697. The wrapper
restores both. Six tests cover offsets, misses, empty and multi-node
trees, a wrapped deque, sign, tiny and unordered ratios, endpoints and
both extreme sizes just below ratio 1.

[compare.py](compare.py) checks the complete STT_FUNC, actual .text FDE,
CFI, CIE outside the personality address and all 28 LSDA bytes. There
are 790/864 raw equal bytes. All 19 RELA operands are four-byte PC32,
PLT32 or GOTPCREL fields. The two Once references use addend 116 and
the rest −4. Each instruction and destination is checked separately.
Placing them reproduces 864/864 bytes. Exactly one same-size .text FDE
matches outside these fields. Each target byte flip and each destination
shift fails, 883 controls per build. Placements use observed destinations.

## Limits

The lookup and tree calls use five-byte forwarders versus target bodies
of 214 and 548 bytes. The fallback projection models only the first map.
The comparison checks the floating constants, Once location, cell payload,
vtable header and linked slots. It leaves initializer and vtable code,
growth, allocator, unwind runtime and final linking open. No component
gate requested. Can the same iterator wrapper recover the recipient
loop in 0x4479590?
