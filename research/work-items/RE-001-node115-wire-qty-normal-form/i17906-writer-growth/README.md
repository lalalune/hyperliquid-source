# RE-001 #17906 · Do both WireQty writers share the same growth path?

Assets / rust-alloc, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8950a434562bf4c655273176731bb218af356e46. Static reads only.

## Reproduce

Use the two offline locked RE-004 builds in ../i17906-unwind-routing/README.md
with rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. From the repository root after those build commands run

```bash
p=research/work-items/RE-001-node115-wire-qty-normal-form/i17906-writer-growth
python3 "$p/growth.py" >work/i17906/growth && diff -u "$p/raw.txt" work/i17906/growth
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

The previous vtable comparison masked direct calls. Following ELF VA
0x41c5ad5 through slots +24 and +32 gives two E8s at 0x4125a3e and
0x4125940. Both resolve to 0x43bd910. Both callers load ECX and R8D
with one. The separate write_str call via 0x64df508 imports memcpy.
The linked symbols support RawVec reserve and finish_grow for the next
two complete FDEs. raw.txt records bytes, FDE VAs, resolved calls,
symbols, input hashes and zero-based mismatch positions for both builds.

| Target VA interval exclusive end | Raw equal | Equal outside call operands |
|---|---|---|
| 0x43bd910..0x43bd99e | 132/142 | 130/130 |
| 0x43bd550..0x43bd639 | 217/233 | 217/217 |

The mask is four bytes per E8 rel32 or FF15 RIP displacement at the
listed offsets. No branch, literal or other instruction is masked.
The 378 caller bytes are repeated context. Redirecting just the masked
write_char call by one byte breaks convergence. Flipping the carry
branch at reserve +26 or the first grow byte breaks text comparison.

## Interpretation and limits

For these byte writers, addition carry at 0x43bd92a routes to the
zero-argument-value error path. Otherwise the new capacity is the unsigned
maximum of twice capacity, required length and eight for valid inputs.
The call at 0x43bd96f supplies this capacity in RCX. Result tag one
routes to 0x43bd998. Success stores the new pointer and capacity at
0x43bd97f and 0x43bd983. Both error calls share slot 0x64df498.
The four inner growth destinations are logged only. Allocator equivalence,
actual dispatch and hosted CI remain open. No new registration or gate,
given existing dependency rows node115-coll-w12-43bd910 and
node115-w20-unattributed-b-43bd550. Next distinguish both error exits.
