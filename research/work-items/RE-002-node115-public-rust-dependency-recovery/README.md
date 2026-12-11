# RE-002 · socket2 keepalive and zmij formatter data on node #115

**Both complete 227-byte keepalive helpers reproduce at their captured addresses from licensed socket2 source.** Target SHA-256 is `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The socket2 comparison covers two dependency functions in the transport component. The two candidate releases produce the same function body and cannot be distinguished by these bytes.

| Target ELF virtual address interval | Raw object bytes equal | Equal after resolving four GOTPCREL relocations |
| --- | ---: | ---: |
| `[0x5c68520, 0x5c68603)` | 215/227 | 227/227 |
| `[0x5c68610, 0x5c686f3)` | 215/227 | 227/227 |

The denominator is two unique target intervals, 454 bytes. Zero unrelocated objects match a complete target body. Two complete bodies match after placement. No bytes are masked. This result uses 0.4.10 with libc 0.2.149 and 0.5.7 with libc 0.2.150 as candidate builds, counting their alternative matches once per target. The original libc version, original compiler flags, complete socket2 coverage and runtime library implementations remain open.

## Build and evidence

At repository base `043140db1f03cf49f10d462436a5f385ad28abb3`, the [earlier comparison](../RE-012-keepalive-source-115/README.md) retained 418-byte unoptimized objects and four different-extent comparisons against the same two target FDEs. Its optimized build inlined the internal helper. Here `-Clink-dead-code=yes` retains the complete symbol `socket2::sys::set_tcp_keepalive` in unmodified optimized crate code. Each of the two functions' source and target extents is independently bound to an actual FDE. The earlier packet retains the target disassembly, exact callers and option protocol.

[The complete offline record](comparison.json) gives the source bytes, object, archive and body hashes, rustc identity, build flags, FUNC symbols, FDE PC32 relocation, four text relocations, target dynamic symbols and per-window results. The verifier checks the captured ELF digest and uses its actual `.rela.dyn` and `.dynsym` to resolve the three `setsockopt` fields to GOT slot `0x64e1410` and the `__errno_location` field to `0x64dffc8`. It computes each signed displacement from the source relocation, placement VA and named slot. Wrong import, wrong base, opcode corruption and truncation controls each fail whole-body equality. The calculation uses the captured function placements and GOT layout as inputs. It does not independently reconstruct the link map.

The four pinned crates.io archives and licenses are already in [the licensed archive bundle](../RE-012-keepalive-source-115/source-provenance.json). Rustc 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2) compiles each libc and socket2 pair from its original sources, using the per-release libc cfg list retained in the earlier source-build record. socket2 uses edition 2018, feature `all`, release optimization, one codegen unit and unwinding on `x86_64-unknown-linux-gnu`. No Cargo resolution or network access is required.

## Replay

Run from the repository root with Python 3.12+, Capstone 5 and the installed Rust 1.95.0 Linux toolchain.

```sh
packet=research/work-items/RE-002-node115-public-rust-dependency-recovery
mkdir -p work/public-rust-dependency-recovery
python3 -B "$packet/verify.py" > work/public-rust-dependency-recovery/replay.json
cmp "$packet/comparison.json" work/public-rust-dependency-recovery/replay.json
```

The 454-byte [placed source output](placed.bin) concatenates the compiled body at the first VA and then at the second VA, with no padding. Each candidate's independent four GOTPCREL calculations produce the identical file. The verifier compares its recomputation with the retained file by default. Pass `--emit-placed work/public-rust-dependency-recovery/placed.bin` to emit a fresh copy from the compiled object and independently resolved import slots. The retained output uses the upstream MIT terms for [socket2](LICENSE.socket2-MIT) and [libc](LICENSE.libc-MIT).

Two clean builds on Linux x86-64 produced identical full reports, SHA-256 `3613cbd3a7f2689c3248f373ca8ad2a61fc9283b8ec794c7e5b3d270501a0041`. Only source compilation and static ELF parsing run. No component gate is requested. A next question is whether a version-specific, non-identical body in one of the two callers' dependency chains distinguishes the two socket2 releases.

## zmij floating-point formatting data

The full `zmij::STATIC_DATA` object built from MIT-licensed zmij 1.0.23 matches **17,152/17,152 raw bytes** in node #115 at ELF VA `[0x950b00, 0x954e00)`. It appears once in the captured ELF, lies entirely in `.rodata`, and has zero relocations in the source object. This includes the x86-64 formatting data structure with its powers-of-ten and digit tables. The source and target SHA-256 are `1eee6b36c8fe2e172970e29da93b9d06824b4d5bce4aef4da5daeae86bd57b9f`. The compiled source symbol sets the length; the capture supplies the matching interval and three independent code references. No target data symbol size is available.

The registered `write_to_zmij_buffer` bodies begin at `0x5d0e0a0` (f32) and `0x5d0e4c0` (f64). With all source relocations retained they match every byte outside relocation fields. Two source PC32 references in the f32 body and one in the f64 body identify the data object. The three corresponding target RIP-relative instructions resolve to the start of the same full table. The recorded body comparisons cover 939/1,050 and 868/945 raw bytes respectively. This packet closes those three data references. The other relocation fields, panic helpers, and whole-crate coverage remain open. The data bytes are independent of the catalogue's `.text` denominator.

The [offline report](zmij/comparison.json) includes each source displacement offset, target instruction byte sequence, and full-object bounds and digest. Tests rejected final-byte corruption, a one-byte shift and truncation. From the repository root run the second comparison with Python, Capstone, Rust 1.95.0 and the [published crate archive](https://static.crates.io/crates/zmij/zmij-1.0.23.crate). The verifier checks its SHA-256 against the existing locked version before extracting it.

```sh
packet=research/work-items/RE-002-node115-public-rust-dependency-recovery
python3 -B "$packet/zmij/compare.py" ~/.cargo/registry/cache/index*/zmij-1.0.23.crate > work/public-rust-dependency-recovery/zmij-replay.json
cmp "$packet/zmij/comparison.json" work/public-rust-dependency-recovery/zmij-replay.json
```

The byte registry counts each complete keepalive function once. It retains the earlier 418-byte source comparisons under `prior_candidate`. The earlier verifier required its opt0 build to occupy the canonical registry row, which prevented registering the linked build. Its replay now verifies the original opt0 records and checks that their target, bounds, digest, ownership and unresolved version assignment agree with the canonical row.
