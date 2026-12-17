# RE-002 #3929 · Boxed StringError on Linux x86-64 node #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Scope is rust-alloc / boxed.

## Evidence

- Change types: non-ui
- Test results: Boat Linux AMD64. On the base, `make doctor` passed with exact rebuild unavailable and `make verify` passed (39 imports, 9,673 packet manifests). Packet commands below. See submission for tested commit.
- Proof of change: Five existing `node115-i3929-hsf-*` windows at 0x15e0e40, 0x1741500, 0x2cac7b0, 0x2e06910 and 0x2e85710 had 10/14 equal bytes each. The new witness predicts all 70 bytes including 20 displacement bytes. Recommend reviewing those five existing records for upgrade. 0x5cad640 and 0x5cf5da0 already had 14/14. No new extent or gate claimed.
- Runtime logs: [offline.log](offline.log) contains the static replay, mismatches and controls. No captured code ran.

From the repository root with work/index/node-115-fde.tsv present, Python with Capstone and pyelftools, GNU ar and the pinned Rust toolchain, run

```sh
set -e
p=research/work-items/RE-002-node115-dep-rust-alloc-boxed-proof
python3 "$p/verify.py" >work/boxed-replay.log
cmp "$p/offline.log" work/boxed-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Source and placement

RE-002-node115-vendor-inventory/inventory.json and RE-002-build-provenance/provenance-115.json give no boxed.rs pin. The ELF lacks even the alloc/src/boxed path. Its .comment confirms rustc 1.95.0 and LLD 22.1.2 and the full rustc revision occurs in the file. The stock 59807616e1fa2540724bfbac14d7976d7e4a3860 rust-src library/alloc/src/boxed/convert.rs lines 563–596 define the private StringError and both formatters. The verifier pins the installed source when present and the x86_64-unknown-linux-gnu liballoc archive by SHA-256. These Rust inputs retain upstream MIT/Apache-2.0 terms. No private source, local fork or exact node flags are established.

The independent witness compiles with `rustc +1.95.0 --crate-type=lib -O --emit=obj`. Its boxed_string relocation leads to the Error table. The +56 method's object relocation identifies a 16-byte literal unique in node .rodata. Given each method VA from the target table, the verifier writes the signed PC32 value literal VA minus (method VA + 6 + 4) into the compiler object body and compares every byte. No target displacement is an input. Flipping bit zero at offset six in each captured body after digest verification must fail that comparison. This tests the field the old mask omitted.

Eight decoded caller LEAs reference seven Error tables. The verifier follows ELF RELATIVE addends, checks 24/8 size and alignment, Display supertrait sharing, both null-return slots and provide against compiler code, and reads actual FDE start/range fields via the index. The +64 description literal occurs 31 times, so its seven references are checked by destination content only. Those placements are target-derived. Shared bodies and default methods alone cannot identify a type. The combined table and TypeId evidence supports StringError in these roles without proving caller crate identity.

## Remaining differences

The stock archive's Debug wrapper agrees outside GOTPCREL bytes 16–19. Display also differs at offsets 2, 5 and 9 despite the 16/20 prior catalogue result for 0x141eae0. This archive is a distinct comparison input. The captured tail goes to the catalogued Formatter::pad body, with reordered arguments, while the object names str Display::fmt. Debug reaches the catalogued str Debug::fmt. Helper labels rely on prior catalogue attribution. Neither GOT placement is independently predicted.

All seven drops take the empty-capacity return branch or tail through 0x64df4a0 to 0x635de30. The probe passes 1 in edx to Rust deallocation and spans 24 bytes. The captured 21-byte drops clear edx. The native helper tests edx and branches on nonzero after a size check. This is consistent with a different allocator calling convention. The helper contract, allocator build, optimization history and full constructor equivalence remain open.
