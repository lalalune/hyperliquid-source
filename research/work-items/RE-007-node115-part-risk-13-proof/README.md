# RE-007 #3916 · risk · part-risk-13

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 9daf9eb398a6d9318f8320303a9c3658aa72ce79 plus the accompanying
consumer.rs change. No external source reference. The crate was unchanged
during checkout updates from the initial regression run at 60903ab09f9b391b119211d42f43c56793bb2669.
All addresses are ELF VAs except explicitly relative object offsets.

## What happens to spare capacity after duplicate removal?

The existing equal-key packet describes the retained prefix. This checks its
storage. lib.rs imports node115-clearinghouse-ntl-ratio/lib.rs by path, scans
two spans and builds four-u64 rows starting at capacity four for a nonempty
result. consumer.rs handles completed reports up to 20 rows and accepts
post-sort input separately. No Cargo dependencies beyond the standard library.

### Observations

offline.log records three indexed .eh_frame extents and selected bytes.
0x4474a92 calls 0x3db8470 before 0x4474aa2 calls 0x3cc5d00.
Counts below two fall through to 0x3cc5d29. After compaction, 0x3cc5e4c
compares RCX with 64 and JBE transfers the count through R12 to 0x3cc5d2c.
Above 64 the call goes to 0x3892060. Both flat paths prepare four words
(capacity, base, zero, count) and pass zero in ESI to 0x4568bd0.

At 0x4568bea CMOVA selects max(count, minimum), here count. JBE at
0x4568bf1 skips all writes for sufficient tight storage. For spare capacity
and zero length the head is cleared at 0x4568c5c. For positive length
head + length equals the selected size, so SETA yields zero. Head is less
than size, 0x4568c21 takes the branch and zero head is at most capacity
minus length at 0x4568c6f. Neither case needs a row move. The positive
path requests count shifted by five through slot 0x64df588. The empty
path passes old capacity shifted by five via 0x64df4a0 and sets pointer
word 8. Successful paths store pointer and selected capacity at 0x4568cf4/f8.

### Reconstruction and comparison

The registered foundation helper node115-w20-unattributed-b-4568bd0
supports interpreting this as VecDeque shrink_to(0). A contiguous Vec
with shrink_to_fit models the head-zero capacity outcome on this build.
The old code left 130 slots for zero rows (before.log, new boundary test
alone before the implementation change). tests.log covers 0/1/2/64/65
survivors, a real collector capacity change from four to two and the
existing independent SQLite row checks. The 65-row test observes storage
at tree input only.

Equal keys now exchange three payload words. Both eight-instruction
sequences match after the simultaneous Rust-to-target register substitutions
printed in offline.log. No offsets, widths or other operands are masked.
Changing the first load from -48 to -40 in a copy fails comparison.
The Rust post-sort object function spans 454 bytes versus 481 for the
native consumer with sorting and tree dispatch. An exploratory standalone
VecDeque/BTreeMap wrapper also missed (2788 bytes at -O). No whole-function
identity or new registerable byte window. Allocator internals, unwind,
exact container ABI, large-sort tie order and downstream tree state remain
open. Next trace the tree result at the caller. No target execution.

## Offline replay

Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e). From the root, using at most two Cargo jobs, run

```sh
p=research/work-items/RE-007-node115-part-risk-13-proof
s=src/node115-notional-collector
mkdir -p work/r13
export CARGO_TARGET_DIR=$PWD/work/r13/target CARGO_BUILD_JOBS=2 TMPDIR=$PWD/work/r13
make doctor
make verify
python3 "$p/verify.py" >work/r13/replay.log
diff -u "$p/offline.log" work/r13/replay.log
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml"
python3 research/work-items/RE-007-node115-notional-equal-key-consumer/compare.py
rustfmt +1.95.0 --edition 2024 --check "$s/consumer.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The before run appended flat_storage_tracks_survivors_only to the Cargo
command. The verifier prints the exact rustc object build command.
