# RE-001 #3906 Foundation elapsed wait counter

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 89b2ef0d75e184bf884563de7e4027fed0f09b45. The parent packet covered
the deadline argument. This adds wait_total_ns in src/node115-billion-remainder/lib.rs
(revision-local SHA-256 487b1ec03c29361345e24237e50728ca8bb1b06c918a09adbc3cd9b097011d6e)
for the update following either kind of wait.

## Evidence

offline.log records original ELF VAs, FDE headers and bytes. Within the
4063-byte caller at 0x6367e60, timed calls fall through to 0x6368132 and
0x636876e. Untimed calls jump there at 0x6368269 and 0x63689ab. The
return status is unused. Each join reads gettimeofday and scales microseconds
by 1000. The full 18-byte helper 0x63bfb70 combines the low qword with
seconds times a billion. The earlier sample at rbp-0x178 survives in memory
addressed by r13 or r12. The later sample replaces the temporary at rbp-0x150.

At 0x63bfc00 the 25-byte comparator subtracts the reverse unsigned borrow
from the forward less-than bit. With later in RDI and earlier in RSI (both
pointers), only a positive EAX reaches subtraction at 0x63bfc40 then addition
at 0x63bfc20 (11 bytes each). Both touch qwords. The destination comes from
rdx+0xc8 saved at rbp-0x1b0 on the first path and r15+0xc8 on the second.
The inferred elapsed total wraps on addition. The unsigned comparison skips
a wrapped end below the start even if wall time advanced.

## Reproduction

From the repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and rustc 1.95.0 (59807616e), run the following. The parent
verify.py supplies the pinned ELF, CIE, PLT and CFG readers. Only locally
compiled Rust runs. The probe uses rustc -O, edition 2021 and the crate's
dependency-free lib.rs. Cargo uses its existing lockfile.

```sh
d=research/work-items/RE-001-node115-part-foundation-30-proof
s=src/node115-billion-remainder
p=$d/elapsed-counter
cargo +1.95.0 fmt --manifest-path $s/Cargo.toml -- --check
cargo +1.95.0 clippy --offline --locked --manifest-path $s/Cargo.toml --all-targets -- -D warnings
cargo +1.95.0 test --offline --locked --manifest-path $s/Cargo.toml -- --test-threads=1
python3 -B $d/verify.py >work/i39after
diff $d/offline.log work/i39after
python3 -B $p/replay.py >work/i39replay
diff $p/offline.log work/i39replay
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

The existing 240-case deadline replay is unchanged. tests.log records seven
passing tests. Four conversion paths agree with optimized Rust on the same
400 vectors including signed and unsigned boundary crossings. The replay
rejects inverted JLE, shifted ADD call and changed SETB at both sites.
Assume valid initialized samples, disjoint storage and ordinary SysV returns.
Extreme words test arithmetic only. This is a static lift of selected paths
in native dependency code. No byte masks, new registered windows, two-build
identity, scheduler behavior, whole-ELF or gate claim. Next resolve the
separate clock used to store the pre-wait word at +0xb0.
