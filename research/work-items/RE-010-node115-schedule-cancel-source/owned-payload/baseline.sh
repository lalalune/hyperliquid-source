set -eu
p=research/work-items/RE-010-node115-schedule-cancel-source/owned-payload
mkdir -p work
d=$(mktemp -d work/dispatch-before.XXXXXX)
git show 5311bc32569b8fe19076134a0a78c31b5195a2c4:src/action-dispatch/src/accounts/cancellation_inputs.rs >"$d/inputs.rs"
sed -e '/^#\[path/d' -e 's/, PayloadFields//' -e '/^fn row/,$d' "$p/drop.rs" >"$d/compare.rs"
cat >>"$d/compare.rs" <<'RS'
fn main() {
    assert_eq!(size_of::<Payload>(),216);
    assert!(!std::mem::needs_drop::<Payload>());
    let mut ring = VecDeque::with_capacity(4);
    ring.extend((0..4).map(|n| (n,[0;27])));
    ACTIVE.store(true, SeqCst);
    drop(Additional::Deque(ring));
    ACTIVE.store(false, SeqCst);
    assert_eq!(COUNT.load(SeqCst),1);
    assert_eq!(SIZES[0].load(SeqCst),896);
    println!("base Payload needs_drop=false, ring deallocation bytes [896]");
}
RS
rustc -O --edition 2021 -A dead_code "$d/compare.rs" -o "$d/compare"
"$d/compare"
