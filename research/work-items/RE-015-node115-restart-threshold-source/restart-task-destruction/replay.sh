set -euo pipefail
b=artifacts/node/115/hl-node
c=src/node115-restart-delay
w=work/i3927dec/destruction
mkdir -p "$w"
echo RE-012 i3927 Linux node 115
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c"/{comparison/task.rs,src/child.rs,Cargo.lock}
uname -sm
rustc -Vv
python3 -V
objdump --version | head -1
readelf -wf "$b" | grep -A1 -E '^(004cf420|004cef9c|004d1324) '
readelf -Wr "$b" | grep -E '^00000000064df(4a0|4c0|dc0) ' | tee "$w/slots"
objdump -wd -Mintel --start-address=0x2b346c6 --stop-address=0x2b346eb "$b"
mkdir -p "$w/default"
rustc --edition 2024 -O -Clto=thin -Ccodegen-units=16 -Coverflow-checks=yes --emit=obj --out-dir "$w/default" "$c/comparison/task.rs"
echo 'Default cold-callsite threshold, complete sections'
objdump -h "$w"/default/task.task*-cgu.0.rcgu.o | grep 'text.*drop_in_place'
objdump -wd -Mintel --start-address=0x5ce8580 --stop-address=0x5ce8618 "$b"
for run in a b; do
  dir="$w/$run"
  mkdir -p "$dir"
  rustc --edition 2024 -O -Clto=thin -Ccodegen-units=16 -Coverflow-checks=yes -Cllvm-args=-inline-cold-callsite-threshold=80 --emit=obj --out-dir "$dir" "$c/comparison/task.rs"
  files=("$dir"/task.task*-cgu.0.rcgu.o)
  test "${#files[@]}" = 1
  o=${files[0]}
  for name in Task Stage Trailer; do
    sec=$(objdump -h "$o" | awk -v n="..$name" '/\.text.*drop_in_place/ && index($2,n){print $2}')
    objcopy -O binary -j "$sec" "$o" "$dir/$name"
    objcopy -O binary -j ".gcc_except_table.${sec#.text.}" "$o" "$dir/$name.eh"
    objdump -r -j "$sec" "$o" | awk '/R_X86_64/{print $1,$2,$3}' > "$dir/$name.rel"
    sha256sum "$dir/$name"{,.eh,.rel}
  done
done
for f in {Task,Stage,Trailer}{,.eh,.rel}; do cmp "$w/a/$f" "$w/b/$f"; done
python3 "$(dirname "$0")/compare.py" "$w" "$b"
