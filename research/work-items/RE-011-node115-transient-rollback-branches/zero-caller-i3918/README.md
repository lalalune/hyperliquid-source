# RE-011 #3918 · evm · zero-old transient removal caller

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 27bea8cc8c6e0b21dd54bc8cf9e85bee0dbc57e3 exposed separate address
lookup and prehashed erase. The physical crate now combines them using the
selected inner table's hash state and projects the removed value.

## Reproduce

From root with work/ present and locked dependencies cached:

```sh
p=research/work-items/RE-011-node115-transient-rollback-branches
m=src/node115-transient-rollback-branches/physical/Cargo.toml
python3 $p/zero-caller-i3918/replay.py
cargo test --manifest-path $m --offline --locked --release
cargo fmt --manifest-path $m --check
cargo clippy --manifest-path $m --offline --locked --all-targets -- -D warnings
```

## Evidence

offline.log contains versions, ELF VA disassembly (.text offset VA minus
4096), FDE lines, symbol sizes, object bytes and relocations. Static only.
The zero path calls [0x5be3340,0x5be33fd) at 0x5be3a0c. A null lookup
sets the result tag to zero. Otherwise +0x20 of the selected map supplies
the accumulator. The input buffer starts empty. At 0x5be2d40 the empty
path folds the first pair of lanes and buffers the next pair with bit
count 128. The caller finishes that pair before erase. Only tag 1 copies
the 32 bytes at stack +40 to output +8, skipping the key. The journal
ignores this return. tests.log covers absence, neighbors, stored zero,
distinct value, repeated removal and surviving outer membership.

## Implementation and comparison

Two clean cargo rustc --release --offline --locked builds with --emit=obj
-Crelocation-model=pie produce one complete caller candidate, 174/189
raw and 189/189 placed. Propose evm registration for this adapter alone.
Only four signed PC-relative fields, all addend -4, are placed:

| Offset | Object kind | Destination |
|---|---|---|
| 0x16 | PLT32 | 0x5be2460 lookup |
| 0x30 | GOTPCREL | 0x64dfa78 seed slot, RELATIVE 0x64ffe90 |
| 0x4a | PLT32 | 0x5be2d40 slot hash |
| 0x8b | PLT32 | 0x5be1140 erase |

The replay checks direct call bytes and destinations independently, resolves
object symbols and verifies the complete lookup and erase again. No vtable.
All four shifted destinations, per-byte flips and length changes fail.
The local hash helper is unmatched at 198 versus 188 bytes. The existing
node115-w4-thinlto-rust-core-5be2d40 reference independently matches all
188 target bytes. No duplicate credit or claim of local linked identity.
The optional context wrapper is outside this window. No seed initialization,
nonzero branch, whole ELF or progress gate claim. Next compare outer
reservation on vacancy at 0x5be1e70 against the pinned map entry behavior.
