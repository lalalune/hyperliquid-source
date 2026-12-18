set -eu
base=research/work-items/RE-012-node115-greeting-pool-59ea8a0
scratch=$(mktemp -d work/greeting-worker.XXXXXXXX)
cp "$base/view.rs" "$scratch/view.rs"
flags='-C remark=inline -C llvm-args=-inline-threshold=200'
case ${2:-selected} in
    selected) ;;
    default) flags='-C remark=inline';;
    single) ;;
    *) exit 2;;
esac
if [ "${2:-selected}" != single ]; then
    # A second Rayon job retains an independent use of the payload destructor.
    sed -i '/black_box(wrapper/i\    black_box(release as *const ());' "$scratch/view.rs"
    cat >>"$scratch/view.rs" <<'RS'
#[inline(never)]
pub fn release(pool: &rayon_core::ThreadPool, payload: Live) {
    pool.install(move || drop(payload))
}
RS
fi
sed "s/--crate-name probe/--crate-name probe $flags/" "$base/build.sh" >"$scratch/build.sh"
bash "$scratch/build.sh" "$1"
