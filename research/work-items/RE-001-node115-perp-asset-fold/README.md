# RE-001 #3929 · Consuming wire assets for a perpetual market set

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c4898211e5. Exchange allocation, rust-alloc dependency.
S3 row 27397 has empty attribution. Can the Vec iterator step at
0x2706300 explain which resolved indices enter the ordered set?

## Observations

The complete FDE covers ELF VAs [0x2706300,0x27064f2), LSDA 0x230f70.
In the 932-byte FDE at 0x22b9fe0, calls at 0x22ba043 and 0x22ba114
obtain the first and subsequent items. Its caller at 0x2784e50 sets
the residual tag to 0x1a2 and tests it after calling at 0x2784e94.

The step compares the pointers at +8 and +24, returning 2 at exhaustion.
Otherwise it advances by four and passes a u32 and tables at context
+0x7c0 and +0x90 to slot 0x64e5b38 → 0x46aac00. The [resolver
comparison](../RE-004-i3908-b19-wire-asset-and-scaled-product/) supplies
the perp/spot interpretation. On tag 0x1a2 a nonzero market tag sets
error 0x174. For a perpetual market, multiplication by
0x346dc5d63886594b and shifting the high word right eleven implement
unsigned division by 10,000. A mismatched group sets error 0x156.
Equality returns 1 with the original resolved index in RDX. A resolver
error propagates. At 0x27063f3 and 0x2706426 the prior residual is
checked before replacement. A live error goes through 0x277e390.
The unwind path also stores the replacement and resumes.

## Comparison

The independent probe collects a fallible map over Vec<u32>::into_iter
into a BTreeSet. The compiler symbol identifies alloc's IntoIter::try_fold.
The [earlier asset-key probe](../RE-010-node115-asset-key-try-fold/)
provides the representative error, market, tables and external resolver
declaration. Only the layout and tags used here are inferred.

Two independent builds agree on the object body, relocations and frame.
487/498 raw, all 486 bytes outside one GOTPCREL and two PLT32 operands.
bodies.bin contains the object bytes before relocation. census.json
retains their offsets, symbols, addends, CIE, CFI, LSDA and differences.
The verifier checks each destination against the resolver GOT binding,
drop FDE start and unwind import and compares exception data. Omitting
any field breaks comparison. All 498 one-bit changes and two boundary
changes fail. A non-moving capture of the context and group references
in an exploratory build produced 501 bytes.

No caller or helper credit. The exact error variants, complete drop
behavior, indirect callers, runtime bindings and whole-ELF integration
remain open. No vtable observed in this FDE. No gate requested. Next
recover the 932-byte collector including its sort call and cleanup.

## Replay

Linux x86-64, rustc 1.95.0 (59807616e), cached locked dependencies,
Python 3.12 and Capstone 5.0.7. From repository root run

```sh
p=research/work-items/RE-001-node115-perp-asset-fold
(cd "$p" && sha256sum -c MANIFEST.sha256)
tmp=$(bash "$p/build.sh")
python3 -B "$p/census.py" "$tmp" >work/perp-asset-fold.log
diff -u "$p/offline.log" work/perp-asset-fold.log
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Static object comparison only. build.sh uses the locked end-block harness
for jemalloc and compiles with ThinLTO, checked overflow, opt-level 3,
16 codegen units and saved objects. No resolver is linked or executed.
Regenerate with --write. Initial registration uses --register then
make catalogue.
