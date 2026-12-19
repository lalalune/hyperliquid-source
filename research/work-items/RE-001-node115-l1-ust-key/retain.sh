set -eu
p=research/work-items/RE-001-node115-l1-size-readers
sed '/^pub fn keep_sizes() {/a\    std::hint::black_box(<i64 as serde::Deserialize>::deserialize::<\&mut super::Reader> as *const ());' "$p/build.sh" | bash -s -- "$1"
