set -eu
p=research/work-items/RE-005-node115-m-serialization-b
w=$PWD/work/msb
mkdir -p "$w"
lld=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld
compile() {
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 --crate-type=rlib "$@"
}
(cd research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/harness
compile --crate-name=bincode_fork -o "$w/libbincode_fork.rlib" z_forks/bincode-fork/src/lib.rs)
for t in u32 u64 usize; do
    compile --emit=obj --extern bincode_fork="$w/libbincode_fork.rlib" --cfg "$t" --crate-name probe_$t "$p/probe.rs" -o "$w/$t.o"
done
cd "$w"
"$lld" -flavor gnu -pie --gc-sections --icf=all --no-relax -e probe_u32 -u probe_u64 -u probe_usize u64.o u32.o usize.o -o probe
