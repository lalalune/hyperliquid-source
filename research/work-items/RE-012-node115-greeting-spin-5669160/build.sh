set -eu
base=research/work-items/RE-012-node115-greeting-pool-59ea8a0
temp=$(mktemp -d work/spin-probe.XXXXXXXX)
n=481
case ${2:-selected} in
    selected) ;;
    below) n=480;;
    *) exit 2;;
esac
cp "$base/view.rs" "$temp/"
sed "s/--crate-name probe/--crate-name probe -C remark=inline -C llvm-args=-inline-threshold=$n/" "$base/build.sh" >"$temp/build.sh"
bash "$temp/build.sh" "$1"
