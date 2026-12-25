# RE-008 #3926 · Does terminal alignment explain the total stake frame?

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 911c12cc9dc33dd7a87220a8399674183ac1c90d. MIT static comparison.

## Reproduce

At repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
binutils 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
Only reconstructed tests execute.

```sh
d=research/work-items/RE-008-node115-i3926-pair-a
p=$d/quorum-total-frame
w=$(bash "$d/quorum-drain-archive/build.sh")
for i in weight-join fold-join selection-callees total-frame; do
    bash "$d/quorum-$i/build.sh" "$w" >"$w/$i.log" || exit 1
done
python3 -B "$p/check.py" "$w" >"$w/result"
grep -v '^$' "$w/total-frame.log" | cmp "$p/tests.log" -
diff -I '^lib.*[.]rlib ' "$p/trace.log" "$w/result"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The previous selection-unwind replay stopped on historical selection
archive hashes. archives.log gives historical then current hashes. All ten
object hashes and the rest of the selection trace reproduced. Compare
complete archives between fresh runs and restrict historical hash checks
to objects. The cause of archive drift is unresolved. The parent fold
trace is required verbatim. No mask on placed bytes.

## Evidence and implementation

The sibling total.rs build has the expected code but a 40-byte terminal
FDE. Add a separate Rust consumer of the existing timestamp deque in the
probe, retaining the same predicate, iterator, two reductions and flags.
This changes compiler layout without editing any frame or injecting bytes.
It is a layout experiment only. No inference about a node pop operation.

Both builds call the total definition via PLT32 at predicate offset 320.
The complete readelf extents in ELF VAs are 0x4d3e1a0..0x4d3e30d
(351/365 raw) and 0x4e406f0..0x4e4098d (653/669 raw). The parent
comparison resolves PC32 and GOTPCREL destinations including both
navigate.rs records and unwrap_failed. Both code comparisons place
all bytes using S+A-P. trace.log preserves bytes, relocations and hashes.

In both objects the FDE ends the eight-aligned section. At 0x1e0 the
record ends at 0x208. At 0x1f4 it ends at 0x218. The length word and
four terminal DW_CFA_nop bytes account for the entire difference. This
supports terminal alignment as the explanation. The new 36-byte record
matches 25 bytes raw and all 36 at 0x1303734 after placing the backward
CIE distance and two signed PC32 references. Also match the header pair
at 0xc59e9c, personality CIE at 0x103d604 and 16-byte table at 0x37d3c4.
The old full extent fails. Every single low-bit flip across these 92
metadata bytes and 1,034 code bytes fails equality in the new comparison.

## Results and limitations

Both tests passed including strict threshold, representation and saturation
cases. No registration or gate requested. The catalogue already includes
node115-re008-validator-weight-folds-4e406f0. Validator location records
remain external bindings. The selected fold is 1021 versus 515 bytes.
Next isolate the tree step inlining choice to match both reductions in
one build. No runtime unwinding or integrated ELF claim.
