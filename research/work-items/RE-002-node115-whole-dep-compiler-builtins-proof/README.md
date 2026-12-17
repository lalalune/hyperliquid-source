# RE-002 #3929 · Incoming calls to compiler-builtins on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. Foundation dependency evidence only.

## Observations

The 17 previously compared functions in [0x63efd60,0x63f0957) receive
**356 GOT calls and 17 direct calls from 151 distinct FDEs** under the
traversal below. Two direct calls are internal (feature detection and xgetbv).
All 15 other direct sites have independently linked caller bodies already
in the native registry. The replay checks all five complete caller extents,
their source fixture and target digests, and exact linked bytes.

* RocksDB SkipListRep::UniqueRandomSample at 0x6066f20 calls sqrt once.
* Four tikv-jemalloc-sys profiling functions at 0x63c6bf0, 0x63ce240,
  0x63ce510 and 0x63cf9d0 call 0x63efe40 four, four, two and four times.
  That same round body receives 80 calls via GOT 0x64e1890. This binds
  native and Rust consumers to one implementation address. The stripped
  image does not establish which weak definition or alias won resolution.

Ten R_X86_64_RELATIVE entries in .got bind to function starts. The eleventh
in-range addend initializes writable dispatch at 0x64ffe00 to 0x63f06a0.
The FMA wrapper loads it at 0x63f0214. A subsequent dispatch choice is
runtime dependent. The 47 loads in the log include this read and do not
contribute to call counts.

## Cross-crate placement

The vendor overflow census masked ten four-byte fields in the 669-byte
rust_decimal 1.36.0 ToPrimitive::to_f64 candidate at 0x5c44b40. Six can
be placed using helper identity and the inverse RELATIVE map. Offsets
are relative to the source function, in decimal.

| Field | Resolved implementation | Slot | Use |
|---|---|---|---|
| 89 | __floattidf | 0x64e1888 | call |
| 428 | __udivti3 | 0x64dfaf8 | call |
| 472 | __floattidf | 0x64e1888 | load r13 |
| 499 | __floatuntidf | 0x64e61e8 | call |
| 603 | __powidf2 | 0x64e7460 | call |
| 629 | round | 0x64e1890 | call |

The verifier requires zero source fields, GOTPCREL with addend -4 and
computes slot - field VA - 4. All 653 compared bytes agree, up from 629.
Only 593, 650, 659 and 665 remain masked. The symbol assignments above
are inferred from target edges. The old census retains relocation kinds
without names, so this is a conditional placement proof. Swapping the
two conversion RELA addends in memory preserves both valid entries and
breaks the caller comparison. No new whole-window registration proposed.

## Build and scope

The vendor inventory has no compiler-builtins entry among vendored or
fork paths. The build provenance commit path and ELF .comment agree with
rustc 1.95.0 (59807616e1fa2540724bfbac14d7976d7e4a3860) and LLD 22.1.2.
The installed rust-src compiler-builtins 0.1.160 is a sufficient public
source candidate. The verifier pins its Rust file tree and invokes rustc
directly with the flags in source_replay. Upstream compiler-builtins and
libm terms apply (see RE-002-node115-compiler-runtime-source-cohort).
No upstream source or objects are redistributed here.

The arithmetic-link comparison supplies expected raw hashes and placements.
The sqrt-link result supplies the additional start. Fresh ELF FUNC sections
give 2,800 equal bytes before placement and all 2,905 after 28 PC32/PLT32
fields. No code mask or padding credit. Exact symbol matching initially
failed on the FMA FUNC private LLVM suffix. Only terminal .llvm.<digits>
is ignored in symbol lookup. This replay conditions on prior outgoing
data addresses and does not independently reconstruct their layout.
Local edits outside the compared bodies, inlining, private Cargo graph,
exact flags and the original linker invocation remain unresolved.

The verifier reads .eh_frame_hdr and follows actual FDE pointers to check
PC-relative starts and ranges against the ELF. It scans .text for rel32
branches, RIP-relative indirect calls/jumps and MOV loads to the selected
entries or slots. Starting at the enclosing FDE entry it follows direct
branches and fallthrough, including assumed call returns, stopping at
indirect jumps, returns and traps. It requires decoded operands and matching
instruction ends. This is static reachability under those assumptions.
Jump tables, exception entries, register calls, other encodings and code
outside indexed ranges can escape it. All 48 unconfirmed candidate ends
are retained. No execution or whole-crate coverage claim.

## Offline replay

From repository root on Linux AMD64 with Rust 1.95.0 and rust-src,
GNU nm/ar, Python 3, Capstone 5.0.7 and pyelftools 0.32, run

```sh
p=research/work-items/RE-002-node115-whole-dep-compiler-builtins-proof
mkdir -p work/wholecb
python3 -B "$p/verify.py" > work/wholecb/replay.txt
cmp "$p/offline.txt" work/wholecb/replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

After the summary, offline.txt lists destination, mode, caller FDE start,
instruction VA, raw encoding and operand destination (hex). For a load
the first column is the initial pointer value. Only static inputs are read.
