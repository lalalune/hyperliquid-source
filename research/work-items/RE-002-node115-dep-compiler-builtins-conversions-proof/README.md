# RE-002 #3929 · Decimal conversion calls on Linux x86-64 #115

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base d032b0fd2b33daa7382533c73e57dfc624779fd9. Foundation, compiler-builtins.
Change type non-ui. This packet adds only the verifier, offline output, notes and
manifest. Can independent source symbols and disjoint data references explain
every difference in node115-ovf-vendor-5c44b40?

## Observations

ELF virtual addresses [0x5c44b40,0x5c44ddd) agree with the actual .eh_frame
range and index 121241. The catalogue reports 637/669 raw, 629/629 outside
ten four-byte fields. The earlier whole-dep-compiler-builtins proof conditionally
placed six fields using inferred labels and left 16 bytes masked. The fresh
rust_decimal 1.36.0 object reproduces the registered unplaced SHA-256 and
names all seven GOTPCREL and three PC32 references. All 32 differing bytes
are explained. The verifier compares source spans directly and checks each
signed displacement against destination + addend - field VA. No bytes are
patched or excluded. Candidate for coordinator review is **669/669 placed**
in the existing row, with zero new extent.

* The pinned whole-dependency verifier's source_replay rechecks the 17
  builtins bodies and their prior placements against this ELF. Each named
  helper has one inverse RELATIVE slot in .got. The multiply overflow
  symbol matches the independently linked Rust core row at 0x1681dc0.
* The 10.0 and packed sign constants have multiple copies. The source
  merge entries match a mulsd in the registered RocksDB compaction scorer
  at 0x5f7e420 and a movapd in round at 0x63efe40. Those disjoint bodies
  select 0x4593e8 and 0x4559c0 before caller comparison.
* The object's R_X86_64_64 path relocation, length and source coordinates
  identify core/src/num/mod.rs line 1305 column 5. Replacing the local
  rust-src prefix with /rustc/<commit>/ and recalculating path length
  selects one RELATIVE-backed descriptor at 0x64c1070.
* Capstone follows direct branches and fallthrough from entry assuming
  calls return. All ten fields end at reached instruction boundaries.
  The prior load at 0x5c44d15 feeds **two** 41ffd5 calls at 0x5c44d22
  and 0x5c44d4f. The intervening unsigned conversion uses a different
  slot at 0x5c44d31. No intervening instruction explicitly writes r13.
  The zero-scale signed call at 0x5c44b97 is separate.

## Interpretation and limits

Under SysV AMD64 callee preservation of r13, the scaled path uses signed
conversion for remainder and quotient and unsigned conversion for the power
of ten. The source uses unsigned values here. The 96-bit coefficient bounds
both quotient and remainder below the signed limit. This explains why the
signed lowering can agree. Static reachability does not establish runtime
inputs. The round alias is assigned by the prior body match. Weak symbol
selection, private changes elsewhere and original build flags remain open.

The vendor inventory lists unversioned rust_decimal and no compiler-builtins
vendor or corresponding fork. ELF .comment and provenance agree with Rust
1.95.0 and LLD 22.1.2. Source pins and helper hashes are in offline.txt.
The original locked census Cargo build was unavailable offline (missing
arc-swap index entry). Direct rustc uses only std features for the three
locked packages, with the packaged README for the doc include. The standalone
object differs at 11 non-field positions. The 16-unit rlib with embedded
bitcode disabled matches. This comparison does not isolate a unique flag
or recover the Cargo graph. Upstream terms apply to external inputs
(rust_decimal MIT, arrayvec and num-traits MIT/Apache-2.0, Rust compiler
runtime notices in RE-002-node115-compiler-runtime-source-cohort).
No gate changes. A separate check could compare caller unwind instructions.

## Reproduction

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU ar/nm 2.42,
rustc +1.95.0 with rust-src on Linux AMD64. From repository root stage
the following archives from the Cargo cache or static.crates.io under work/.
The verifier checks each against RE-002-node115-vendor-census/build1/Cargo.lock
before extraction. All compilations run sequentially.

```sh
set -e
mkdir -p work
for spec in arrayvec-0.7.4 num-traits-0.2.19 rust_decimal-1.36.0; do
  test -f work/"$spec".crate || curl -fsSL "https://static.crates.io/crates/${spec%-*}/$spec.crate" -o work/"$spec".crate
done
```

Offline checks from root follow. The control redirects the first actual ELF
RELA symbol index to the unsigned helper in a disposable object copy.
It must fail at offset 89. offline.txt records raw caller hex, differences,
field offsets in decimal, instruction VAs, relocation names, addends,
predicted destinations and little-endian displacements.

```sh
set -e
p=research/work-items/RE-002-node115-dep-compiler-builtins-conversions-proof
python3 -B "$p/verify.py" > work/conversions.log
cmp "$p/offline.txt" work/conversions.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

make doctor passed. make verify failed independently before packet changes
and on the tested base in tools/verify_packets.py with a digest mismatch
for src/node115-agent-erase-state/nonce.rs. No captured binary was run.
