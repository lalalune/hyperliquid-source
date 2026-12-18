# RE-002 #11388 #3929 · REVM scalar cleanup in both MSM methods

Foundation / vendored-crates. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 787dc128da with the earlier RE-002 reader comparator. Can one
public build reproduce the two remaining functions that cite the
private fork's bls12_381/blst.rs? Coordinates are ELF VAs, ends exclusive.

## Observations

The LEAs at 0x5bee2b9 and 0x5bee519 read
`48 8d 0d a0 1c 8d 00` and `48 8d 0d 40 1a 8d 00`. Both select
0x64bff60. Its first three words are 0, 0 and 1. The compiler's
DefaultCrypto table agrees on these words and has 18 absolute method
relocations matching the offsets of the node's RELATIVE slots. The
two methods below each have one such reference in the node.

| Table slot | Complete FDE | Method | Raw equal | Fixed equal | Fields | LSDA bytes checked |
|---|---|---|---:|---:|---:|---:|
| 0x64bffd8 | 0x5c1b980..0x5c1c1f9 | bls12_381_g1_msm | 2059/2169 | 2021/2021 | 37 | 112 |
| 0x64bffe8 | 0x5c1c5d0..0x5c1ce93 | bls12_381_g2_msm | 2118/2243 | 2075/2075 | 42 | 128 |

The PC32 pairs at +1900/+1907 and +1970/+1977 select the group-specific
54-byte assertion strings at 0x942938 and 0x94296e and the Location
records at 0x64c09e8 and 0x64c0a00. The strings agree byte for byte.
The records name `z_forks/revm-precompile/src/bls12_381/blst.rs` at
163:5 and 203:5. Public lines and columns agree. File paths differ.
The three normal cleanup calls in each method reach 0x5c37280, a
173-byte loop clearing 32 bytes per element. Two cleanup calls in
each unwind path reach 0x5c1ef50.

## Implementation and comparison

[probe.rs](probe.rs) retains the provider returned by the public API.
[build.sh](build.sh) reduces the existing zf1 probe to its two required
dependencies and pins the derived locks with [locks.sha256](locks.sha256).
This tests a build hypothesis. It does not recover the node's Cargo graph.
The reference uses revm-precompile 36.0.3 with std, blst, secp256k1 and
portable, blst 0.3.17, zeroize 1.8.2 and tikv-jemallocator 0.6.0.
Only revm-precompile has a codegen-unit override of 15. All builds use
opt-level 3, overflow checks and ThinLTO.

[msm.py](msm.py) compares complete ELF STT_FUNC sections from two build
directories to digest-checked FDE extents. Only four-byte PC32, PLT32
and GOTPCREL fields from the objects are masked. No operands are filled.
[records.json](records.json) reports their targets, dynamic bindings,
raw and fixed differences, source CFI and LSDA. CFI agrees after ignoring
trailing zero padding. The full object LSDA contents agree at the node's
LSDA pointers. Changing the first bit, shifting the comparison one byte
or dropping the first relocation rejects each root.

- With zeroize 1.8.2, revm-precompile 36.0.0 and 36.0.1 reproduce the
  same [bodies](bodies.bin), CFI and LSDA as 36.0.3. The two earlier
  release locks also change android_system_properties from 0.1.6 to
  0.1.7, outside the Linux build. Zeroize 1.8.1 with 36.0.3 also matches.
- Changing only zeroize from 1.8.2 to 1.9.2 yields [2664 and 2776
  bytes](newer.bin). Neither extent qualifies. The out-of-line calls to
  the vector drop loop disappear from the normal paths.
- Removing the 15-unit override produces 16 objects and [these bodies](default.bin).
  G1 still qualifies in text but its exception table changes. G2 is
  2247 bytes. Four moves at object offsets 713, 722, 810 and 819 use
  movdqa where the target uses movaps at 713, 721, 808 and 816.
  No length adjustment or aligned-byte credit for unequal extents.

## Results and limitations

Only the two MSM methods are registered. The same build qualifies 17
of 18 table methods in text. Slot +56, bn254_g1_mul at 0x5beb600,
has 1258 bytes against 1201. All seven checked local helper bodies
qualify, including 0x5c38d60 and 0x5c38f70 for the two input decoders,
0x5c1f4a0, 0x5c1f2e0 and 0x5c1f3c0 for vector growth, and both cleanup
helpers. All four positive version combinations leave the same +56 gap.
With 16 units the +56 method qualifies but +136 and +144 fail. Zeroize
1.9.2 with 15 units loses +104, +120 and +136 as well as +56.
The table controls retain the compiler hashes and lengths for each slot.
No extra credit for those comparisons. The registration
excludes every control, helper and alternative release.

The result constrains zeroize and code generation in this probe.
Neither the private revision nor a unique version or partition follows.
Indirect iterator methods, external library bodies, recursive helper
bindings, CIE/personality, full LSDA boundaries and linked placement
remain open. No gate change. Next isolate the +56 loop at offset 866 and test whether a single
partition can also retain the two MSM methods and +144 pairing check.

## Reproduce

From repository root on Linux x86-64 with GNU sed, Python 3.12.3,
pyelftools 0.33, rustc and Cargo 1.95.0. Use fresh work/i16{probe,zero,
v0,v1,z1.8.1,a,b} directories and the cached zf1 crates plus the three
control versions. The original first directory reused other Cargo
products during the sweep. The second started empty. Only the final
revm-precompile object files are needed for replay. No executables ran
from the probe or captured artifacts.

```sh
p=research/work-items/RE-002-revm-msm-zeroize
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, elftools; print(sys.version.split()[0], elftools.__version__)'
sha256sum -c "$p/locks.sha256"
python3 "$p/msm.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

[offline.log](offline.log) retains the static replay. Regenerate with
`msm.py --write`, `register.py --apply` and `make catalogue`.
