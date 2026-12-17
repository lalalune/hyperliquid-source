# RE-002 #3929 · Rust std exception integration on Linux x86-64 #115

Target artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. Foundation, dependency rust-std.

Do the published libstd cleanup tables, personality and resume edges survive the final link across crates? The replay finds 41 distinct FDEs including addr2line/gimli instantiations, thread, Unix OS, sync, I/O and Rust personality code. It independently recovers 37 starts and symbols from RE-002-node115-std-census. All four other starts already have catalogue windows. No additive code coverage or gate change.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, GNU ar 2.42. Replay below. The integration submission supplies the tested commit.
- Proof of change: 1,128 exact object LSDA bytes in 41 disjoint spans, 68 distinct per-function landing pads and 41 statically reachable resume calls in 39 functions. Two have two calls each. Two have none. All 41 one-bit corruptions of the actual rel32 operands fail the same import-route check.
- Runtime logs: [offline replay](offline.log). No target execution.

From repo root with the #115 FDE index and published rust-std installed for rustc +1.95.0 x86_64-unknown-linux-gnu, commit 59807616e1fa2540724bfbac14d7976d7e4a3860, LLVM 22.1.2, run

```sh
set -e
d=research/work-items/RE-002-node115-whole-dep-rust-std-proof
python3 "$d/verify.py" >work/std-replay.log
cmp "$d/offline.log" work/std-replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Reconstruction

The node .comment agrees on rustc 1.95.0 and LLD 22.1.2. Replay uses the published MIT/Apache-2.0 Rust object directly from the census-pinned archive (both digests and member in the log). No recompilation or copied bodies. Pair each .gcc_except_table with its text through PC32 relocations nine bytes apart in the object FDE. Search the indexed .text FDEs by range and exact table content. Re-read each accepted target FDE's PC, range, LSDA, CIE link and augmentation from the ELF. Compare CFI instruction bytes and CIE except its personality pointer. The object DW.ref.rust_eh_personality and target CIE 0x103d604 both select Rust personality. The latter's indirect PC-relative field reaches 0x64efa28 whose RELATIVE addend is the matched rust_eh_personality at 0x5cad7b0.

Compare 23,158 text bytes excluding 1,828 bytes of four-byte ELF relocation fields. Decode ULEB call-site ranges, require in-body instruction starts for landing pads and walk direct branches and fallthrough from their union. Check each object _Unwind_Resume PLT32 at a target call through PLT 0x63f0a50, RIP-relative jump and JUMP_SLOT 0x64ee178. Offsets in the log are relative to function start. This static CFG admits returning calls and both conditional successors. It establishes possible edges only. No unwinder execution, action semantics, dynamic provider or other masked operand equivalence is claimed.

## Attribution and negative evidence

Of 255 object tables, 211 have no size plus table candidate. Five candidate pairs fail code comparison. For two ambiguous write_fmt bodies the LEA at +0x21 selects an adapter vtable. Match size/alignment and all four RELATIVE targets against object slot relocations and method code outside relocation fields. Swapping adapters fails on write_str (108 vs 230 bytes). Vec<u8> at 0x5caca20 uses 0x64c2e30 and Unix Stderr at 0x5cad560 uses 0x64c2ec0. This corroborates existing labels across the alloc/std boundary. The two 75-byte drops at 0x5c73300 and 0x5c73ef0 still admit both SupUnit and gimli Unit. Both rows are retained per address and counted once. For Thread::new at 0x5c87b50 the next indexed table starts 24 bytes beyond the 56 compared bytes. Those 24 bytes remain unassigned.

Coordinator candidates are the LSDA spans in offline.log, deduplicated by address, for metadata review only. The log also checks all five build-provenance std_dep occurrence counts. Vendor inventory separately exposes hashbrown 0.15.2 and 0.16.1 under z_vendor. The shared version cannot establish shared code. No distinct hashbrown, miniz_oxide or rustc-demangle body attribution follows here. The results support published-object compatibility. Remapped paths alone cannot exclude a matching rebuild. Local edits elsewhere, private forks, Cargo locks, LTO and exact node flags remain unresolved.
