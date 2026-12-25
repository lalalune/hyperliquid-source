set -eu
p=research/work-items/RE-010-node115-schedule-cancel-source
mkdir -p work
d=$(mktemp -d work/order-base.XXXXXX)
git show 979e54f1087face16d2e4af454ebde601b97900f:src/action-dispatch/src/accounts/cancellation_inputs.rs >"$d/inputs.rs"
sed '/^#\[path/d; /^fn check(/,$d' "$p/owned-payload/drop.rs" >"$d/main.rs"
# The old prefix cannot own a buffer. Keep its first word as a marker.
sed 's/first: VecDeque::with_capacity(first)/opaque: [first,0,0,0]/;s/assert_eq!(sizes, expected);/assert_eq!(sizes == expected, (!indices, first) == (true, 0));/' "$p/orders-drop/observe.rs" >>"$d/main.rs"
rustc --edition 2021 -A dead_code -A unused_imports -O "$d/main.rs" -o "$d/test"
"$d/test"
