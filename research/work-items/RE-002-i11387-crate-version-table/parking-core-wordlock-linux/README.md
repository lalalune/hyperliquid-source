# RE-002 #11387 — Can WordLock identify the parking_lot_core release?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Changes are confined to
this directory (replay, stdout and evidence). Static comparison only.

## Finding

Keep both candidates. The parent table has 14 matching positions and
24 descriptors. RE-002-node115-parking-lot-link already matched 0.9.12
with a separate Tokio graph. Here the genuine net-utils Cargo release
build and **both** registry releases independently match 548/548 bytes
after resolving all three object relocations. Thus a match on these
bodies cannot exclude 0.9.10. No new window or progress credit.

| WordLock method | Target VA interval, exclusive end | FDE bytes | Incoming RELATIVE slot |
| --- | --- | ---: | --- |
| unlock_slow | 0x5bb66b0..0x5bb678b | 219 | 0x64ec150 |
| lock_slow | 0x5bb6790..0x5bb68d9 | 329 | 0x64ec160 |

Both local lock graphs resolve parking_lot 0.12.3 with default enabled,
parking_lot_core 0.9.12 with no features, cfg-if 1.0.5, libc 0.2.191 and
smallvec 1.16.6. The release fingerprint confirms the core feature set.
The vendored 0.9.12 src tree equals the registry tree. Its normalized
Cargo.toml omits Redox and Windows dependencies. Comparing the two
registry src trees shows changes to the deadlock detector's thread IDs,
an unused UnparkHandle re-export and SGX/Windows files. These offer
little leverage in this Linux configuration. The captured feature set
and exact source identity remain unknown.

## Replay from repository root

Fetch only if absent. Archive digests in replay.py were checked against
https://index.crates.io/pa/rk/parking_lot_core. Both packages use
MIT OR Apache-2.0. Their license files remain in the archives.

```sh
mkdir -p work/p11387
for v in 0.9.10 0.9.12; do
  f=parking_lot_core-$v.crate
  test -f work/p11387/$f || curl -fsSL "https://static.crates.io/crates/parking_lot_core/$f" -o work/p11387/$f
done
d=research/work-items/RE-002-i11387-crate-version-table/parking-core-wordlock-linux
python3 "$d/replay.py" > work/p11387/replayed.log
cmp "$d/offline.log" work/p11387/replayed.log
```

Use Python 3.12 without -O, GNU binutils 2.42 and Rust 1.95.0 on
x86_64-unknown-linux-gnu with a fresh work/p11387/build for the first run.
The script builds net-utils offline with async-tcp,channels,peer-stream.
It extracts the actual Cargo object, then compiles each public lib.rs
directly with that build's extern rlibs, edition 2021, opt-level 3,
panic abort and one codegen unit. This isolates source changes without
changing either lock. No node build or execution. The older release
warns about the unused re-export.

## Binding and controls

offline.log retains readelf frame and dynamic relocation rows, target
disassembly, object hex and relocation records. File offsets equal VAs
minus 0x1000 here. Unlock tail-jumps through syscall. Lock loads the
yield and syscall slots into r12 and r13, then calls through each.
The local std yield_now is a single indirect jump to sched_yield.
We explicitly fold that thunk for comparison. This is a conditional
link model, with no claim about the original LTO pipeline. Both external
slots come from named GLIBC_2.2.5 imports. For each zero object field
write signed LE32(slot VA - field VA - 4). No masks, padding or target
instruction bytes used to construct candidates. Flipping bit zero at
entry or at each individual field rejects 5/5 mutations per build.
No libc implementation, remaining callers, global data, other crates
or whole ELF closure is implied. Next test a release-sensitive site in
another range row before selecting a pin.
