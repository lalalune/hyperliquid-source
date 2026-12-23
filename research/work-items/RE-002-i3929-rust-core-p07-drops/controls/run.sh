set -eu
: controls/run.sh OUT  builds controls/kbt_only.rs with the build.sh flags at codegen-units 1 to 8 and prints the
: size of the compiled drop_in_place of t452c1b0::S for each count. #115 has 176 B, hex b0.
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=$1
for n in 1 2 3 4 5 6 8; do
  C=$OUT/cgu$n; rm -rf $C; mkdir -p $C
  (cd $C && rustc +1.95.0 --edition 2021 --crate-type bin --crate-name drops4 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Ccodegen-units=$n -Csave-temps -Clinker=/bin/true -Awarnings --out-dir . $HERE/kbt_only.rs)
  printf "codegen-units %s:" $n
  for f in $C/drops4.drops4.*cgu.*.rcgu.o; do nm -S $f | grep "[tT] .*drop_in_place.*t452c1b0..S" | cut -d " " -f2; done
  rm -rf $C
done
