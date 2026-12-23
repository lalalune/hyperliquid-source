set -eu
w=$1
mkdir -p "$w/events"
p=research/work-items/RE-004-i3908-b12-event-log-amount-and-collect/harness/l1/src
cp "$p/events.rs" "$w/"
cp "$p/events/clock.rs" "$w/events/"
sed '/^\/\/\/ Four-word/,$d; /use /d' "$p/parse.rs" > "$w/parse.rs"
sed '/^\/\/\/ Stand-in/,/^}/c #[inline(never)] pub(crate) fn event_hash(mode:u8,a:u64,b:u64,c:u64)->[u8;32]{crate::identifier::event_context(mode,a,b,c)}' "$p/events/record.rs" > "$w/events/record.rs"
sed '/^#!\[no_std\]/d; /^pub fn event_context(/i #[inline(always)]' src/node115-event-context-id/lib.rs > "$w/identifier.rs"
echo 'pub mod events; pub mod parse; pub mod identifier;' > "$w/lib.rs"
echo 'fn main() { linked::events::anchor(); }' > "$w/main.rs"
rustc --edition 2021 -O --crate-name node115_event_context_permutation --crate-type rlib src/node115-sponge-permutation/lib.rs --out-dir "$w"
cd "$w"
rustc --edition 2021 -O -C overflow-checks=yes -C codegen-units=256 --crate-type rlib --crate-name linked lib.rs --extern node115_event_context_permutation=libnode115_event_context_permutation.rlib
rustc --edition 2021 -O -C overflow-checks=yes -C lto=thin -C save-temps main.rs -L . --extern linked=liblinked.rlib -o linked
nm -SC linked | grep -E 'linked::(events::log_|events::record::event_hash)'
