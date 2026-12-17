# RE-011 #3918 · restoring a nonzero transient word

Component evm, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 016ecc764dbf4951b64fbe938efef13ec4246e26. Independent MIT
wrapper over licensed hashbrown 0.17.2 and foldhash 0.2.0 per the sibling
removal packet and locked checksums. This adds physical replacement and
vacant insertion for an already selected inner table. Previously only a
logical map restore and the physical removal were available here.

## Reproduce

From root, Linux x86-64, pinned Rust 1.95.0, GNU binutils, Python 3 with
assertions enabled. Cache the locked packages first. Versions in offline.log.

```sh
mkdir -p work
s=src/node115-transient-rollback-branches/physical
p=research/work-items/RE-011-node115-transient-rollback-branches
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
cargo clippy --offline --locked --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
cargo test --offline --locked --manifest-path "$s/Cargo.toml" --release
python3 "$p/inner-remove-i3918/replay.py"
python3 "$p/inner-insert-i3918/replay.py"
```

## Evidence

Change types: non-ui

Test results: both profiles pass both tests, including 1,024 inserts,
replacements with displaced values and reverse removals. fmt and clippy
pass. Removal replay still gives 348/348 raw twice after explicit lane
writes. Its live source hash was refreshed after replay.

Proof of change: [offline.log](offline.log) contains target disassembly,
the caller edge at ELF VA 0x5be3a2c, FDE and raw release object comparisons.
On a hit 0x5be2104 copies the displaced 32 bytes to output +8 then overwrites
the value and returns tag 1. A vacant probe remembers the first special
control while searching for an existing key. At 0x5be2214 a wrapped
candidate landing on a full bucket reselects from the aligned first group.
At 0x5be2165 the previous low bit charges growth only for empty slots,
the item count increases, and both controls receive the high seven hash
bits. Insertion returns tag 0. Zero growth calls reserve before lookup.

Runtime logs: offline.log includes the loop counterexample and both clean
builds. No captured execution or emulation.

## Implementation and comparison

Proposed controller registration for evm with dependency hashbrown, FDE
[0x5be1fd0,0x5be222b), file offset VA minus 0x1000. One normalized-only
body, previously unregistered. Iterating the four u64 lanes gives 19 raw
differences and a seed field at +0x1b. Explicit writes in the same order
yield 593/603 raw and 603/603 after placement. Source SHA-256
`dae9561701d95ee170f725d3d7acdaad6d9c5154e60462d03a9f002c686ea664`,
target and placed SHA-256
`d23f2e8885c58d61ae87d89d35e0d30caf3a5b9a0231d0f539cdf1162e64c1e5`.

Only the following signed 32-bit object relocations are placed by
destination plus addend minus field VA. No other masks apply.

| Offset | ELF relocation | Addend | Destination and validation |
|---|---|---|---|
| 0x17 | R_X86_64_GOTPCREL | -4 | 0x64dfa78 relative to seed storage 0x64ffe90 |
| 0x1b3 | R_X86_64_PC32 | -5 | 0x450790 equals all 16 bytes of .LCPI0_0 |
| 0x232 | R_X86_64_GOTPCREL | -4 | 0x64ec280 relative to reserve FDE 0x5be12a0 |

Each run detects three wrong placements, one bit flip per byte and two
extent changes. The prior RE-002-node115-hashbrown-revm-context-link
supports the reserve assignment. These are target layout bindings.

## Results and limitations

The standalone reserve symbol is 1,720 bytes versus 1,083 in the target.
Its edge resolves, its local body differs. Seed initialization, outer
address creation, caller identity, integrated execution and whole ELF
remain open. No gate requested. Next compare the outer entry specialization
at 0x5be1e70 and its transition to this helper.
