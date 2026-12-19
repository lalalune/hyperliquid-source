RE-010-node115-rand-shuffle-16-5a8a610
======================================

Status: the rand 0.8.5 shuffle instance for 16-byte elements (0x5a8a610, 619 B) matches node #115
outside its 13 relocation operands, and every operand is bound to its linked destination. This is
upstream crate code: the window is tagged dependency vendored-crates (component foundation), like
its 20-byte sibling node115-thread-rng-shuffle-57e91c0. It is not first-party credit.

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Observations (from verify.py and location.py; raw output in offline.log)
------------------------------------------------------------------------

| FDE | Bytes | Equal outside relocations | Relocations | Direct call sites |
| --- | ---: | ---: | ---: | --- |
| 0x5a8a610 | 619 | 567 / 567 | 13 | 0x4e36ff6 |

- The only call site is in the registered window node115-thread-rng-shuffle-4e36fb0 (the
  thread_rng shuffle helper for 16-byte elements; RE-010-node115-thread-rng-shuffle, which left
  this callee unregistered). overlaps.py printed nothing. Two clean builds agree.
- Operands: GOT slots whose RELATIVE values are ReseedingCore::reseed_and_generate 0x5bb9850 (3
  sites), rand_chacha refill_wide 0x5bba800 (3 sites) and core panic_bounds_check 0x1680cbf (2
  sites); RESEEDING_RNG_FORK_COUNTER at 0x64fff30 (3 RIP-direct loads); and one panic Location
  0x64b9330 = z_vendor/rand-0.8.5/src/seq/mod.rs:590:18 (both bounds checks of the swap). Every
  1-bit flip of the linked bytes and every renamed source symbol is rejected.
- codegen-units 2, 4 and 8 give a 366-byte shuffle (gen_range for the 64-bit bound out of line);
  codegen-units 1 gives 619.

Source and build devices
------------------------

The body is rand 0.8.5 SliceRandom::shuffle (gen_index with the u32 and usize gen_range paths,
BlockRng over ReseedingCore<ChaCha12Core, OsRng> inlined, slice swap). The probe instantiates it for
(u64, u64), a layout stand-in for the 16-byte element. zz_keep takes the address of the instance:
without it LLVM promotes the &mut ThreadRng argument to the Rc pointer (scratch build, not archived),
while #115 loads the Rc pointer inside the function. codegen-units 1 is a build device; the node's
real unit split is not established.

Reproduction
------------

The probe builds offline once its pinned crates are fetched (cargo +1.95.0 fetch --locked with
the probe's Cargo.toml as manifest). Then:

    python3 research/work-items/RE-010-node115-rand-shuffle-16-5a8a610/verify.py
    python3 research/work-items/RE-010-node115-rand-shuffle-16-5a8a610/location.py
    python3 tools/run_tests.py --only tests/test_rand_shuffle_16_5a8a610_115.py
