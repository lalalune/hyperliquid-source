# RE-012: connect stat64 fallback timestamps to gossip reload

- Component: `node-runtime`; bounded continuation of [issue #3927](https://github.com/lalalune/hyperliquid-source/issues/3927).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`; all addresses below are original ELF VAs.
- Method: static ELF/FDE and instruction-byte verification. No node execution, syscall, filesystem probe, instruction emulation, or network action.

## Question and result

The existing [gossip timestamp packet](../RE-012-node115-gossip-mtime-precision/README.md) establishes that producer `0x15027d0` reads modification seconds and nanoseconds from its 176-byte metadata result at offsets `+0x78` and `+0x80`. It explicitly leaves the stat64 fallback variant open. The [metadata fallback packet](../RE-012-metadata-fallback-115/README.md) establishes that a successful imported `stat64` copies 144 bytes into metadata output `+0x20` and returns tag 0. This packet binds those facts to the amd64 glibc `stat64` layout and the producer's success path.

In the pinned glibc 2.39 x86-64 `struct stat64`, `st_mtim.tv_sec` is at raw offset `0x58` and `st_mtim.tv_nsec` at `0x60`. The target copies raw bytes `[0, 0x90)` to metadata output `+0x20`, so those fields land at metadata offsets `+0x78` and `+0x80`, respectively. The timestamp producer rejects metadata tag 2, but allows tag 0 to continue. It reads those two qwords, rejects nanoseconds `>= 1,000,000,000`, and, on its already-documented successful conversion path, emits the same three-word tuple described by the existing timestamp packet. The reload owner then applies its existing lexicographic comparison.

Therefore, conditioned on the statx helper returning fallback tag 3, `stat64` succeeding, the timestamp being valid, and the existing conversion/helper calls returning normally, the stat64 fallback feeds the same timestamp tuple into the same gossip reload comparison. This is a static conditional data-flow result. It does not establish that the fallback occurs on a live host, that a particular filesystem timestamp exists, or that all reload/cache paths behave this way.

## ABI source and evidence

The layout attribution uses the x86-64 `struct stat64` declaration in glibc 2.39, pinned at commit [`ce65d944e38a20cb70af2a48a4b8aa5d8fabe1cc`](https://github.com/bminor/glibc/blob/ce65d944e38a20cb70af2a48a4b8aa5d8fabe1cc/sysdeps/unix/sysv/linux/x86/bits/struct_stat.h). Field order and the x86-64 widths place `st_mtim` at `0x58`; its two 8-byte `timespec` members place seconds at `0x58` and nanoseconds at `0x60`. This is ABI interpretation, while the target byte copies and reads are independently checked against the pinned ELF.

The verifier checks the complete indexed FDE hashes for metadata entry `0x5c9c810..0x5c9ca28` and timestamp producer `0x15027d0..0x15028e1`, the exact fallback branch/call/copy/tag instructions, producer tag and timestamp loads, and both relevant relocation records. It also checks the projection and fallback facts retained by the earlier packets. Those packets remain the source for their broader claims; this packet claims only the ABI-to-producer join.

```sh
PYTHONPATH=tools python3 research/work-items/RE-012-node115-gossip-stat64/verify.py
```

## Boundaries

The call's actual runtime result, loaded symbol interposition, current statx capability cache, filesystem state, concurrency and other cache writers are unobserved. No source-level defect or required code change is inferred. This result closes the specific stat64 timestamp-field join left open by the earlier packet; it does not close the separately open long-path analysis.
