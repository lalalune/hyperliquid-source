# RE-001 #11390 p03 · KZG scalar reader at 0x5c1aec0

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. MIT. No gate change. Published-crate code
(`dependency: vendored-crates`, `vendored-crates:revm-precompile`), not first-party credit.

## Result

0x5c1aec0..0x5c1afc3 (259 bytes, a complete .eh_frame FDE) equals one rebuilt post-ThinLTO function outside its two
GOTPCREL fields: 253 raw-equal bytes, 251 one-bit changes outside the fields rejected (`packet.py --verify`,
[offline.log](offline.log)).

Function: revm-precompile 36.0.3 `kzg_point_evaluation::blst::read_scalar_canonical`: `blst_scalar_from_bendian`,
then `blst_scalar_fr_check`; on failure it returns the error and the inlined zeroizing drop of the `blst_scalar`
clears the 32 stack bytes one volatile byte store at a time. The part list labelled this extent with its neighbour's
name (primeorder `ProjectivePoint` Mul at 0x5c1a680); the code is not that.

References (offline.log): the two calls go through GOT slots 0x64ec3c8 and 0x64ec3d0, whose RELATIVE relocations in
#115 point at 0x5d1ffd0 and 0x5d1fe50, already registered as BLST 0.3.17 `blst_scalar_from_bendian` and
`blst_scalar_fr_check` (the same names the object relocations carry). They are C functions, so the packet reports them
as "got function not in build" rather than comparing bodies. No data references.

The file `src/kzg_point_evaluation/blst.rs` is identical in revm-precompile 36.0.3 and 41.0.0 (offline.log), so this
body does not choose between them. Neighbouring #115 code cites a private `z_forks/revm-precompile` path
(RE-002-revm-msm-zeroize); this function has no path or Location to compare.

## Build

[harness/](harness) is the dependency subset of RE-002-node115-zforks-thinlto-byte-matches/zf1 used by
RE-002-revm-msm-zeroize: revm-precompile 36.0.3 (std, blst, secp256k1, portable), zeroize 1.8.2, tikv-jemallocator
0.6.0, opt-level 3, overflow checks, ThinLTO, revm-precompile at 15 codegen units. The probe only keeps
`revm_precompile::crypto()` alive. `bash research/work-items/RE-001-i11390-p03-kzg-read-scalar/rebuild.sh <new dir>`
from the repository root.

## Method and limits

- The relocation field values are decoded from #115 and their destinations checked against what the object names
  (packet.py docstring). This is not a linked reproduction.
- packet.py is the RE-001-i11390-p03-eip4895-withdrawal-json script with one change: dependency objects are accepted by
  their `.rcgu.o.rcgu.o` name, because rustc shortens the long bitcode file names in this build.

## Check

```
python3 -B research/work-items/RE-001-i11390-p03-kzg-read-scalar/packet.py \
    --packet research/work-items/RE-001-i11390-p03-kzg-read-scalar --verify
(cd research/work-items/RE-001-i11390-p03-kzg-read-scalar && sha256sum -c MANIFEST.sha256)
```
