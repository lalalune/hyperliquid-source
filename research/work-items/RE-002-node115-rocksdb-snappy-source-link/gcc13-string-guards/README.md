# RE-002 #11391 · GCC stack protection in RocksDB string helpers

Foundation / native C++ provenance. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2c805381113feb492106d1a1f7125d14f4204835. MIT probe using installed
libstdc++ headers under their existing terms.

## Reproduce

Run from repository root on Ubuntu x86-64 with Python 3.12.3 assertions on,
make fde-index outputs, GCC 13.3 and binutils 2.42. See results.txt for
versions, header hashes, target FDEs, bytes, relocations and mode totals.
Only offline compilation and static reads occur.

    p=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-string-guards
    python3 "$p/replay.py" > work/guards.log
    cmp work/guards.log "$p/results.txt"
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    objdump -d --start-address=0x5d2e540 --stop-address=0x5d2e6a8 artifacts/node/115/hl-node

## Evidence

The parent archive comparison already matched these windows. It did not
isolate guard selection. The same c.o contributes both the 163-byte helper
at 0x5d2e540 (call at 0x5d2e63e, e8 fd fe ff ff) and the 117-byte vector
destructor at 0x5d35c30. The former passes a stack address to _M_create
for lengths above 15. Its fs:0x28 comparison branches to __stack_chk_fail
at 0x5d2e5de. The destructor calls or tail-jumps to sized delete without
a guard. The helper alone cannot separate strong from all.

## Implementation and comparison

The probe instantiates mutable and const pointer ranges and the destructor.
Two inlining switches expose the local clones in a small translation unit.
Replay resolves compiled PLT32 fields as S-4-P using the four target PLT
stubs checked through RIP-relative jumps to versioned JUMP_SLOT records.
VA minus 4096 gives file offsets here. No masks. Each of 98 edges was
shifted individually by one PLT slot and failed equality in each full match.

Default and explicit strong each reproduce 33/33 FDEs (5333 bytes).
All reproduces 32/33, growing the destructor to 182 bytes. Basic, disabled
and explicit-only each reproduce just the destructor, shrinking both helper
variants to 146 bytes. The 30 mutable and two const placements share code.

## Results and limitations

This narrows effective protection in the GCC 13 harness consistent with
docs/TOOLCHAINS.md. It cannot identify explicit flags versus distro defaults,
prove inlining options, infer uniform package flags or determine Rust profile
settings. Dynamic provider bodies and whole-link placement remain open.
No new windows or gate requested. Next test whether LLD can fold the two
range variants despite their distinct source types.
