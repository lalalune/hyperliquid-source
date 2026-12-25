set -eu
p=research/work-items/RE-010-node115-schedule-cancel-source
mkdir -p work
d=$(mktemp -d work/order-test.XXXXXX)
cp src/action-dispatch/src/accounts/cancellation_inputs.rs "$d/inputs.rs"
sed '/^#\[path/d; /^fn check(/,$d' "$p/owned-payload/drop.rs" >"$d/main.rs"
cat "$p/orders-drop/observe.rs" >>"$d/main.rs"
rustc --edition 2021 -A dead_code -O "$d/main.rs" -o "$d/test"
"$d/test"
