# RE-002-node115-blake3-asm-rodata: .rodata of the BLAKE3 SIMD assembly units in node #115

Status: **closes the blake3 .rodata references**: all 46 distinct rip-relative .rodata targets of the 11 registered blake3 assembly
windows lie in 4 new data windows (960 B).

| Unit | VA | Bytes | Referenced addresses |
| --- | --- | ---: | ---: |
| blake3_sse2_x86-64_unix.S | 0xb9dd00 | 208 | 13 |
| blake3_sse41_x86-64_unix.S | 0xb9de00 | 176 | 11 |
| blake3_avx2_x86-64_unix.S | 0xb9dec0 | 304 | 11 |
| blake3_avx512_x86-64_unix.S | 0xb9e000 | 272 | 11 |

## Method (observations vs inference)

- Observed: GNU as (binutils 2.42, via gcc -c) assembles each unix .S file of blake3-1.7.0.crate (SHA-256 b17679a8..., the
  checksum in the census Cargo.lock) to one object with exactly one .rodata section and no relocations against it. Each section's
  bytes occur exactly once in #115 .rodata, at a 64-aligned address, and the four placements are not in any other data window.
- Observed: a capstone scan of every registered blake3 window (label crate blake3, inside the native block) finds 46 distinct
  .rodata targets, all inside the four placements.
- Limit: identical assembly ships in later BLAKE3 releases (the RE-002-node115-native-dependency-recovery packet used 1.8.5), so
  these bytes do not pin the crate release; 1.7.0 comes from the lock files of the census builds.

## Reproduce

    python3 research/work-items/RE-002-node115-blake3-asm-rodata/verify.py ~/.cargo/registry/cache/*/blake3-1.7.0.crate
    python3 research/work-items/RE-002-node115-blake3-asm-rodata/verify.py      offline: committed pool.bin vs #115 and the registry

offline.log holds the commands and outputs.
