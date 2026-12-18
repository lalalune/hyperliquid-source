set -eu
base=research/work-items/RE-012-node115-greeting-pool-59ea8a0
scratch=$(mktemp -d work/greeting-install.XXXXXXXX)
case "$2" in
    builder) units=4; payload='Vec<Snapshot>';;
    cleanup) units=8; payload=Snapshot;;
    single) exec bash "$base/build.sh" "$1";;
    scalar) units=4; payload=Snapshot;;
    *) exit 2;;
esac
sed "s/codegen-units=4/codegen-units=$units/" "$base/build.sh" >"$scratch/build.sh"
sed '/black_box(wrapper/i\    black_box(release as *const ());' "$base/view.rs" >"$scratch/view.rs"
cat >>"$scratch/view.rs" <<RS
#[inline(never)]
pub fn release(pool: &rayon_core::ThreadPool, payload: $payload) {
    pool.install(move || drop(payload))
}
RS
bash "$scratch/build.sh" "$1"
