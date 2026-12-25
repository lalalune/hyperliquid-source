# RE-010 #3920 DEX singleton membership before user dispatch

Component dex-registry. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e7c4e24f0279179752a54859ff0dd91f8168875c.

## Evidence

The previous name-to-user packet assumed a completed membership probe.
For counts zero and one, this packet resolves the predicate in the three
4040-byte handler FDEs starting at linked VAs 0x2c4d2f0, 0x55b8420 and
0x55b93f0. See target.log for hashes, branches and unmasked instructions.
The earlier packet retains the input copies from request +0x58 to stack
+0x150 and the parallel copy to +0x130 used for the user writer.

The count at row +0x70 selects false at +0x427 for zero, a single entry
through row +0x68 for one and a separate lookup at +0x42b otherwise.
The 54-byte inline sequence [+0x25e,+0x294) compares entry +0x80..+0x93
inclusive to the 20-byte stack key. MOVD zeroes the upper 12 bytes so
the second PCMPEQB contribution for those lanes is true. After PAND,
mask bits 0 through 3 each require two equalities (i and i+16), bits
4 through 15 require one each. SETE accepts only mask 0xffff.

AL is saved at +0x4d5. As shown in selector-dispatch, selectors 0, 1 and
2 branch to writers before the AL test at +0x5fd. The other path tests
AL and branches to +0x700 on zero. This does not establish authorization
or the business meaning of membership.

## Implementation and comparison

Independent Rust in src/node115-dex-registry-user-switch/tests/membership.rs.
EntryPrefix models only the bytes through the key. None leaves the multiple
entry case unresolved. One release test checked empty, equal, multiple
and all 160 unequal single-bit variants. Two optimized standalone object
builds agreed byte for byte. The complete singleton_matches symbol is
50 bytes including RET. Its 49-byte computation uses a separate unaligned
key load, different registers and different instruction ordering. No
aligned raw match claimed. The static comparison derives all 16 mask
requirements from decoded operands for each of four sequences. It rejected
15 target and four Rust mutations of load displacements or the final
mask constant. No captured execution, linker, calls or relocations in
the compared predicate. No registration or full gate requested. Next
check the multi-entry probe's key comparison and returned pointer test.

## Reproduce

From repository root, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
rustc 1.95.0 (59807616e, LLVM 22.1.2), x86_64-unknown-linux-gnu.
Only the test uses Cargo and the existing offline lockfile.

~~~sh
p=research/work-items/RE-007-i3916-dex-user-switch/singleton-membership
c=src/node115-dex-registry-user-switch
mkdir -p work/i3920
for i in 1 2; do rustc +1.95.0 --edition=2021 -O --crate-type lib --emit=obj $c/tests/membership.rs -o work/i3920/m$i.o; done
cmp work/i3920/m1.o work/i3920/m2.o
python3 -B "$p/lanes.py" >work/i3920/lanes.log
cmp work/i3920/lanes.log "$p/target.log"
CARGO_TARGET_DIR="$PWD/work/i3920/sw" CARGO_INCREMENTAL=0 RUSTFLAGS="-Csymbol-mangling-version=v0 -Csave-temps" cargo +1.95.0 test --release --offline --locked --manifest-path $c/Cargo.toml --test membership -- --test-threads=1
sha256sum -c "$p/MANIFEST.sha256"
~~~
