# RE-002 #3929 · REVM MULMOD and its ruint callee

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

Opcode 9 in both `0x6485ef8` and `0x6486c60` selects one complete
168-byte function at `0x432d730`. The [compiler body](bodies.bin)
agrees on 164 raw bytes. The four differing bytes are the entire
unresolved R_X86_64_GOTPCREL field at offset 123. No target operand
enters the compiler output. No complete function is byte-exact.

The [checker](compare.py) uses the [opcode reader](../RE-002-node115-tokio-revm-control-raw/compare.py)
to recover five 256-entry tables from 64 distinct full PUSH, DUP and
SWAP bodies. Four source positions in each table agree with the public
revm-interpreter 41.0.0 probe. Each table has just one slot for its
MULMOD address. The other three tables select larger bodies already
recorded elsewhere.

The compiler calls `ruint::Uint::mul_mod_by_ref`. The native indirect
call at `0x432d7a9` goes through slot `0x64e6dd8` to `0x43bfc80`.
The [modular division comparison](../RE-002-i3929-ruint-modular-division/)
independently associates that helper with this ruint method. The
checker repeats that comparison against the original 1.20.1 artifact,
8,767 raw bytes of 8,909. The current Wave 6 build uses ruint 1.18.0
and produces a 9,089-byte helper. The differing helper gets no new
credit. This call identifies a caller and leaves both the original
crate version and the caller's relocation unresolved.

The [comparison record](records.json) preserves controls and raw
differences. The [build record](local.json) separates input and
object metadata. Two and three library codegen units yield the same
caller. A single unit or a two-unit CacheDB instantiation agrees in
only 120 raw bytes. Sixteen units produce 187 bytes. Each of 164
single-bit changes to literal bytes, omitting the field, shifting the
window and substituting each of the other 255 roles in either table
fails. Neither the private host nor its compilation options are known.

## Offline verification

Use the Wave 6 release/deps directory d, crate archive directory c,
rustc 1.95.0, GNU binutils, a C linker driver, Python 3.11+, pyelftools
0.33 and Capstone 5.0.7 as in the [storage build](../RE-002-node115-tokio-revm-storage-copy/README.md).
The [wrapper](compile_probe.py) uses that pinned library harness and
its existing source licenses. Both builds use the same prebuilt
dependencies. The node and the compiled probes remain unexecuted.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-revm-mulmod
b=$(mktemp -d "$PWD/work/revm-mulmod.XXXXXXXX")
for k in first second; do
  python3 -B "$p/compile_probe.py" --deps "$d" --archive "$c/revm-context-41.0.0.crate" \
    --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
diff -qr "$b/first" "$b/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [paired run](offline.log) used `--strict-local` for identical
input and compiler artifact hashes. Use `--prior-dir` to supply a
separate archive of the pinned modular division evidence if needed.
