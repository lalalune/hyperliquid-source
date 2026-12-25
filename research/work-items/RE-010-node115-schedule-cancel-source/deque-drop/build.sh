set -eu
p=research/work-items/RE-010-node115-schedule-cancel-source/orders-drop
mkdir -p work
out=$(mktemp -d work/dispatch-cleanup.XXXXXX)
cat src/action-dispatch/src/accounts/cancellation_inputs.rs "$p/retain.rs" >"$out/probe.rs"
cat "$p/../deque-drop/context.rs" >>"$out/probe.rs"
sed '/^#\[allow(dead_code)\]/,$d' research/work-items/RE-002-node115-alloc-ring-row-units/probe.rs >"$out/main.rs"
cat >>"$out/main.rs" <<'RS'
#[unsafe(no_mangle)]
pub fn retain() {
    std::hint::black_box(probe::release as fn(_));
    std::hint::black_box(probe::release_all as fn(_));
    std::hint::black_box(probe::clear_more as fn(_));
    std::hint::black_box(probe::clear_set as fn(_));
    std::hint::black_box(probe::rows as fn());
}
RS
(
cd "$out"
flags='--edition=2024 -O -Coverflow-checks=yes -Awarnings -Ccodegen-units=4'
rustc $flags -Cllvm-args=-inline-call-penalty=25 -Crelocation-model=pie --crate-type=rlib probe.rs
rustc $flags --crate-type=staticlib -Csave-temps -Clto=thin --extern probe=libprobe.rlib main.rs
)
echo "$out"
