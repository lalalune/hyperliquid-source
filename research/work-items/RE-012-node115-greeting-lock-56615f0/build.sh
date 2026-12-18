set -eu
base=research/work-items/RE-012-node115-greeting-pool-59ea8a0
worker=research/work-items/RE-012-node115-greeting-worker-59ebeb0
tmp=$(mktemp -d work/lock-job.XXXXXXXX)
case ${2:-selected} in
    selected) cold='-C llvm-args=-inline-cold-callsite-threshold=55' ;;
    default) cold='' ;;
    *) exit 2;;
esac
# Retain the worker packet's second install so the latch setter has two users.
cp "$base/view.rs" "$tmp/"
sed -i '/black_box(wrapper/i\    black_box(release as *const ());' "$tmp/view.rs"
sed -n '/^#\[inline(never)\]/,/^}/p' "$worker/build.sh" >>"$tmp/view.rs"
sed -e 's/--crate-name probe/--crate-name probe -C remark=inline -C llvm-args=-inline-threshold=620 -C llvm-args=-inline-memaccess-cost=20/' \
    -e "s/-C lto=thin/-C lto=thin $cold/" "$base/build.sh" >"$tmp/build.sh"
bash "$tmp/build.sh" "$1"
