# RE-006 · Orderbook #3915 · Collecting a user's slot rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4175e40fd2`. Static ELF virtual addresses. This resolves the mapped
inventory bracket `0x5b6d8f0..0x5b6daaf` as one rust-alloc specialization.

## Evidence

Calls at `0x5596480` and `0x5599df9` reach the same 447-byte FDE.
It advances the ordered map iterator, looks up the key in an index map,
then checks the 24-byte entry's slot index against the vector length at
book+0x90. An invalid map position panics. A missing key, out-of-range
slot, state 2 or mismatched 20-byte user skips that ID. A match appends
a 40-byte record. Four qwords come from slot+0xb0, context+0x110,
slot+0xe0 and slot+0xf0. The final byte comes from slot+0xd2.

| Operand offset | Kind | Checked destination |
| --- | --- | --- |
| 0x1c, 0x67 | PLT32 | 0x51e1590 dying_next |
| 0x9f | PLT32 | 0x4ef4010 get_index_of |
| 0x180 | PLT32 | 0x5963a10 reserve |
| 0x1af | PC32 | 0x649e918 indexmap/src/map.rs line 762 column 26 |
| 0x1bb | GOTPCREL | 0x64df620 to FDE 0x1680cbf |

The [comparison](records.json) retains the six unplaced four-byte
relocations and every raw difference. Both clean Rust builds match
425/447 raw bytes and 423/423 outside the operands. The verifier resolves
the source Location through its filename relocation and checks the target
RELATIVE pointer and full path. The compiler remaps the local vendored
indexmap 2.10.0 root to the observed build path. No code bytes are placed.
The 450 controls change each byte in turn, omit a relocation, change the
Location column and substitute a wrong function symbol.

## Inferences and limits

The projection uses a BTreeMap of IDs, a borrowed filter_map iterator,
a boolean flag, and the MIT [index lookup model](../RE-004-i3908-b11-spendable-freeze-and-collect/harness/one/src/lib.rs)
with its one-codegen-unit profile. A trial borrowing the user directly
produced 415 bytes. Capturing the book and user together and copying the
user before lookup reproduces the stack comparison. Neither the source
type names nor the complete flag domain are established. The two large
callers, lookup, allocator and remaining helpers receive no credit.
The next step is to trace the consumer of the four words and flag.
Component identity stays open.

## Offline replay

From the repository root with the tool versions in [offline.log](offline.log)

```sh
d=research/work-items/RE-006-i3915-user-slot-extend
python3 "$d/verify.py"
CARGO_TARGET_DIR=work/extend-test cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier builds twice with cargo rustc --release --offline --locked,
ThinLTO, overflow checks, -Csave-temps and -Crelocation-model=pie. It
checks all shards before registration and again on replay. The Rust tests
cover layout, empty input, filtering, output order and an existing prefix.
No captured binary was executed.

Repeating the build in another checkout changed the Rust and LLVM symbol
hashes because Cargo includes the absolute remap flag. The two builds
within each checkout must match exactly. Across checkouts only the Rust
hash suffix, LLVM suffix and anonymous constant hash are ignored after
checking every binding and the full Location. The original symbols remain
in the digest-pinned record. No additional code bytes are masked.
