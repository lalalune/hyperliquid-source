# RE-011 #3918 · address reserve and migration

Linux x86-64 evm node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 28ee43aaab17e015b00ebd0a812977f5257e7f88. MIT. Offline only.

## Reproduce

Repository root with work/ and cached physical Cargo.lock dependencies.
Versions, ELF FDEs, disassembly, relocations and results in offline.log.
Only independent Rust test executables run.

```sh
p=research/work-items/RE-011-node115-transient-rollback-branches
m=src/node115-transient-rollback-branches/Cargo.toml
for f in rehash-unwind-i3918 bucket-release-i3918 compact-i3918 address-growth-i3918; do
  python3 "$p/$f/replay.py" >work/resize.log
  cmp work/resize.log "$p/$f/offline.log"
done
cargo test --release --offline --locked --manifest-path "$m" -- --test-threads=1
cargo fmt --manifest-path "$m" --check
cargo clippy --locked --offline --manifest-path "$m" --all-targets -- -D warnings
```

## Evidence

Outer entry (address-reserve-i3918) reaches the slow path via GOT
0x64e6d78. ELF VA [0x5be16e0,0x5be1b1b), file offset VA minus 4096.
The existing linked RE-002 hashbrown specialization at offset 5238
matches 1083/1083, unmasked. No additional registration.
At 0x5be1702 the requested total is carry checked. JBE at 0x5be1733
selects in-place rehash through half the full capacity inclusive.
Otherwise max(total,capacity+1) determines bucket count. Above 14 the
multiply-high sequence implements division of eight times this value
by seven, then BSR rounds up to a power of two. The machine checks
the mask before scaling and bounds the sum by 2^63 minus 16.
Overflow returns zero in RAX on the fallible path. Null allocation
returns 16 with requested bytes in RDX. Nonzero BPL instead selects
separate failure calls. Success uses 0x8000000000000001.

The allocation slot resolves to 0x6355830 (all 194 bytes checked
against RE-002 _rjem_malloc). The memset import fills n+16 controls.
Inverted sign bits, TZCNT and clearing the lowest bit select old rows
in ascending order. The address writer call at 0x5be195a precedes
triangular probing and four 16-byte copies. Only after migration does
0x5be1a87 install the new header and release the old buffer if owned.
LSDA 0x3fd004 covers [0x5be1955,0x5be195f) with landing pad 0x5be1b06.
Its call to [0x5be10e0,0x5be1131) takes the temporary guard at rsp+96.
Stride 64, alignment 16 and the new control/mask yield the same sized
release as the bucket model. No destructor loop runs on copied rows.

## Implementation and comparison

Previously the safe model required an already selected in-place operation.
reserve.rs now dispatches allocated table images through compact, growth,
or error. Callers supply simulated allocation and final hashes. The result
models fallible effects without native panic, OOM handlers or actual frees.
The growth path preserves the old image and releases only temporary storage
on hash error. Full target hash/allocator execution and new model byte
identity remain unclaimed. No gate.

Two builds each compare 8950 sizing cases with a register-arithmetic
oracle reading multiplier and limits directly from #115. There are 2132
overflows and 217 compactions. Strict threshold mutation fails 109 cases.
The harness reuses the pinned compact differential's sysroot map. Across
four clustered layouts, 16 successes and 836 hash interruptions per build
agree on hash order, surviving row bytes and positions, membership counts,
capacity and absence of row drops. Tags are derived from physical positions
and hashes. Release requests are checked against target layout arithmetic.
Null allocator, empty no-op and oversized requests run separately.
tests.log records 13 focused tests. Sibling logs replay unchanged after
including reserve.rs in the compaction harness's temporary build.
Previous rehash.rs b408a013fb0ad81db559142b9a160f335d8283cb1aa59f430734fdf420fb2508,
compact.rs c89646e27ad584cf77da23b42fd059ce4ef143191736576742f24c4ff166787e.
Next bind migration to the address writer with controlled foldhash seeds.
