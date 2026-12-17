set -eu
d=$(dirname "$0")
bash "$d/../pending-body/check.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
# Extend the existing standalone allocator probe with a per-chunk Drop guard.
sed -e 's/FrameSender/TimedSender/g' \
    -e '/^fn main/i struct Tick; impl Drop for Tick { fn drop(\&mut self) { ORDER.store(10 * ORDER.load(SeqCst) + 3, SeqCst); } }' \
    -e 's/from_selected(payload)/from_selected(payload, |index| { assert_eq!(index,0); let guard = Tick; move || { let _retain = \&guard; std::task::Poll::Pending } })/' \
    -e 's/if owned { 12 } else { 1 }/if owned { 312 } else { 31 }/g' \
    "$d/../pending-body/probe.rs" >"$tmp/main.rs"
for profile in debug release; do
    lib=src/node115-owned-frame-send/target/$profile
    rustc +1.95.0 --edition 2024 "$tmp/main.rs" -L dependency="$lib/deps" --extern node115_owned_frame_send="$lib/libnode115_owned_frame_send.rlib" -o "$tmp/trace"
    echo "TimedSender $profile"
    "$tmp/trace"
done
